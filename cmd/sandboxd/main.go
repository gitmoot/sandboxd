package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gitmoot/sandboxd/internal/control"
	"github.com/gitmoot/sandboxd/internal/envd"
	"github.com/gitmoot/sandboxd/internal/firewall"
	"github.com/gitmoot/sandboxd/internal/vm"
	"github.com/gitmoot/sandboxd/internal/worker"
)

// version is the release tag, set at build time by the release workflow
// (-ldflags "-X main.version=vX.Y.Z"). A local build says "dev".
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run := run
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "forget-worker" {
		run = func(ctx context.Context, args []string) error { return forgetWorker(ctx, args, os.Stdout) }
		args = args[1:]
	}
	if err := run(ctx, args); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, args []string) (runErr error) {
	flags := flag.NewFlagSet("sandboxd", flag.ContinueOnError)
	driverName := flags.String("driver", "apple", "VM driver: apple (Apple container on macOS), firecracker (Linux/KVM), or none (a gateway that only schedules onto -enroll workers)")
	fc := addFirecrackerFlags(flags)
	listen := flags.String("listen", "127.0.0.1:43180", "loopback address behind private HTTPS proxy")
	database := flags.String("db", "", "durable SQLite ledger path")
	keyFile := flags.String("api-key-file", "", "0600 file containing E2B-compatible API key")
	cli := flags.String("container-cli", "/usr/local/bin/container", "absolute path to Apple container CLI")
	image := flags.String("image", "", "allowlisted guest image: Linux ARM64 OCI image (apple) or absolute read-only ext4 root image (firecracker)")
	pinImage := flags.String("pin-image", "", "trusted digest-pinned read-only bridge VM image")
	pfSocket := flags.String("pf-socket", "", "root helper Unix socket")
	template := flags.String("template", "", "the local driver's primary gitmoot-strict template identifier, served from -image")
	domain := flags.String("domain", "", "private sandbox DNS domain")
	gatewayHost := flags.String("gateway-host", "", "private HTTPS hostname for header-routed guest traffic")
	portHosts := flags.Bool("port-hosts", false, "also route exposed guest ports by wildcard host <port>-<id>.<domain> (needs wildcard DNS and TLS for *.<domain> in front of sandboxd); without it guest ports are reached only via -gateway-host and routing headers")
	portStreams := flags.Int("port-max-streams", envd.DefaultMaxPortStreams, "maximum concurrent guest port requests (WebSocket and other upgraded streams included) per e2b sandbox; more are refused with 429")
	readyTimeout := flags.Duration("template-ready-timeout", control.DefaultReadyTimeout, "how long create waits for an e2b template's start and ready commands before it destroys the sandbox and answers 503")
	pauseRetention := flags.Duration("pause-retention", control.DefaultPauseRetention, "how long a paused e2b sandbox is kept before it is destroyed (pause needs a local driver that can pause: firecracker)")
	var slots firewall.SlotFlags
	flags.Var(&slots, "slot", "repeatable dedicated labeled host-only Apple network slot, one guest each: name=<network>,ipv4=<subnet>,gw=<gateway>,ipv6=<ula-prefix>")
	workerID := flags.String("worker-id", "", "stable trusted worker identity recorded for every VM")
	cpus := flags.Int("cpus", 2, "CPU limit for each VM")
	memory := flags.Int("memory-mib", 4096, "memory limit in MiB for each VM")
	relayListen := flags.String("model-relay-listen", "", "optional <first slot gateway>:<port> listener for the fixed mTLS model gateway relay")
	relayTarget := flags.String("model-relay-target", "", "loopback endpoint of a fixed SSH reverse tunnel")
	maxVMs := flags.Int("max-vms", 0, "maximum concurrent VMs; zero means one per slot (apple, never more than the slots) or 2 (firecracker)")
	maxPaused := flags.Int("max-paused", 0, "paused e2b sandboxes kept apart from -max-vms, in slots of their own (firecracker gateway only; max-vms + max-paused at most 64); zero counts a paused sandbox against -max-vms")
	maxTTL := flags.Duration("max-ttl", time.Hour, "maximum per-job lifetime")
	var enrolls enrollFlags
	flags.Var(&enrolls, "enroll", "repeatable remote worker the gateway also schedules onto: id=<worker-id>,url=<https worker API URL>,key-file=<0600 per-worker key file>")
	templateArchs := make(templateArchFlags)
	flags.Var(templateArchs, "template-arch", "repeatable template served by enrolled workers: <template>=arm64|amd64")
	var registered control.TemplateFlags
	flags.Var(&registered, "register-template", "repeatable operator-registered template: id=<id>[,arch=arm64|amd64][,image=<image>][,profile=gitmoot-strict|e2b][,alias=<name>]...[,envd-version=X.Y.Z][,hardened=true][,cpus=<n>][,memory-mib=<n>]; "+
		"with an image this host also serves it (a -worker-key-file worker declares only id and image); "+
		"hardened=true (e2b only) gives a read-only, nosuid system disk and runs only on this gateway's local firecracker worker; "+
		"cpus and memory-mib (with an image) replace -cpus and -memory-mib for the template's VMs, which then run only on this gateway's local worker")
	tokenSecretFile := flags.String("token-secret-file", "", "0600 file of at least 32 bytes deriving e2b-profile envd tokens; required with any e2b template")
	workerKeyFile := flags.String("worker-key-file", "", "serve only the enrolled-worker API on -listen, authenticated by this 0600 per-worker key file, instead of the control and guest APIs")
	showVersion := flags.Bool("version", false, "print the release version and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println("sandboxd", version)
		return nil
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("listen address must be an explicit loopback IP and port")
	}
	workerMode := *workerKeyFile != ""
	local := *driverName != "none"
	if local && (*image == "" || *template == "" || *workerID == "") || *driverName == "apple" && (*pinImage == "" || *pfSocket == "") ||
		!workerMode && (*database == "" || *keyFile == "" || *gatewayHost == "" || *domain == "" || strings.ContainsAny(*gatewayHost, "/?# ")) {
		return fmt.Errorf("image, template and worker-id are required for a local driver, plus pin-image and pf-socket for the apple driver; " +
			"a gateway (no -worker-key-file) also needs db, api-key-file, domain and gateway-host")
	}
	if err := checkFirecrackerVolumeFlags(flags, *driverName, workerMode); err != nil {
		return err
	}
	if workerMode && (!local || len(enrolls) != 0 || len(templateArchs) != 0 || *tokenSecretFile != "") {
		return fmt.Errorf("a -worker-key-file worker serves its own apple or firecracker driver and takes no -enroll, -template-arch or -token-secret-file")
	}
	// Before any driver starts: a refused restart must not touch guests.
	if err := control.ValidateTemplateShapes(*template, registered.Templates); err != nil {
		return err
	}
	for id, registeredTemplate := range registered.Templates {
		if workerMode && (registeredTemplate.CPUs != 0 || registeredTemplate.MemoryMiB != 0) {
			return fmt.Errorf("template %q: a -worker-key-file worker serves one VM shape (-cpus, -memory-mib); register cpus and memory-mib on the gateway's local worker", id)
		}
	}
	if *portStreams < 1 || *readyTimeout <= 0 || *pauseRetention <= 0 {
		return fmt.Errorf("port-max-streams must be at least 1, and template-ready-timeout and pause-retention positive")
	}
	if !local && len(enrolls) == 0 {
		return fmt.Errorf("the none driver runs no VMs; it needs at least one -enroll worker")
	}
	if *maxPaused < 0 || *maxPaused != 0 && (*driverName != "firecracker" || workerMode) {
		return fmt.Errorf("max-paused applies only to a firecracker gateway's local driver, and may not be negative")
	}
	var slotNames []string
	switch *driverName {
	case "apple":
		if err := firewall.ValidateSlots(slots); err != nil {
			return err
		}
		slotNames = slots.Networks()
		if err := checkModelRelayListen(*relayListen, slots[0].Gateway); err != nil {
			return err
		}
	case "firecracker":
		// Firecracker guests reach the host only on -fc-host-port, if set;
		// PF slots, the bridge pin and the slot-gateway model relay are
		// Apple-only.
		if len(slots) != 0 || *pinImage != "" || *pfSocket != "" || *relayListen != "" || *relayTarget != "" {
			return fmt.Errorf("slot, pin-image, pf-socket and model-relay flags apply only to the apple driver")
		}
		if err := checkFirecrackerHostPort(*fc.hostPort, *listen); err != nil {
			return err
		}
		if err := vm.ValidateFirecrackerInstance(*fc.instance); err != nil {
			return fmt.Errorf("fc-instance: %w", err)
		}
		if *maxVMs == 0 {
			*maxVMs = 2
		}
		if *maxVMs < 1 || *maxVMs > 64 {
			return fmt.Errorf("max-vms must be between 1 and 64 for the firecracker driver")
		}
		if *maxVMs+*maxPaused > 64 {
			return fmt.Errorf("max-vms plus max-paused must be at most 64 for the firecracker driver")
		}
		// A paused sandbox keeps its slot network: -max-paused adds slots.
		slotNames = vm.FirecrackerSlotNames(*maxVMs + *maxPaused)
	case "none":
		if len(slots) != 0 || *pinImage != "" || *pfSocket != "" || *relayListen != "" || *relayTarget != "" || *maxVMs != 0 {
			return fmt.Errorf("the none driver runs no VMs: slot, pin-image, pf-socket, model-relay and max-vms flags do not apply")
		}
	default:
		return fmt.Errorf("unknown driver %q", *driverName)
	}
	if local {
		if *maxVMs == 0 {
			*maxVMs = len(slotNames)
		}
		if *maxVMs < 1 || *maxVMs > len(slotNames) {
			return fmt.Errorf("max-vms must be between 1 and the %d configured slots", len(slotNames))
		}
	}
	var apiKey, workerKey string
	var remotes []control.Remote
	var tokenSecret []byte
	if workerMode {
		if workerKey, err = readSecretFile(*workerKeyFile, 16); err != nil {
			return fmt.Errorf("worker key: %w", err)
		}
	} else {
		key, err := os.ReadFile(*keyFile)
		if err != nil {
			return fmt.Errorf("read API key: %w", err)
		}
		info, err := os.Stat(*keyFile)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("API key must be in a regular 0600 file")
		}
		apiKey = strings.TrimSpace(string(key))
		if len(apiKey) < 8 || strings.ContainsAny(apiKey, "\r\n") {
			return fmt.Errorf("API key must be a single nonempty value of at least eight bytes")
		}
		if remotes, err = enrolls.remotes(*workerID); err != nil {
			return err
		}
		if *tokenSecretFile != "" {
			if tokenSecret, err = control.ReadTokenSecret(*tokenSecretFile); err != nil {
				return err
			}
		}
	}
	templates, err := mergeTemplates(registered.Templates, templateArchs)
	if err != nil {
		return err
	}
	// A local driver's image allowlist is exactly the images it serves.
	images := control.Images(*image, registered.Templates)
	var driver isolatedDriver
	var volumes vm.Volumes
	var egressPolicies vm.EgressPolicies
	switch *driverName {
	case "apple":
		gate, err := firewall.NewClient(*pfSocket)
		if err != nil {
			return err
		}
		apple, err := vm.NewAppleDriver(*cli, images, slotNames, *workerID, *pinImage, gate)
		if err != nil {
			return err
		}
		if err := apple.EnsureSystem(ctx); err != nil {
			return fmt.Errorf("start Apple container services: %w", err)
		}
		if err := apple.CleanupGuests(ctx); err != nil {
			return fmt.Errorf("remove stale guest VMs before firewall admission: %w", err)
		}
		if err := apple.StartPin(ctx); err != nil {
			return fmt.Errorf("start trusted bridge pin: %w", err)
		}
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := apple.CleanupGuests(cleanupCtx); err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("leave PF armed; guest cleanup failed: %w", err))
				return
			}
			if err := apple.StopPin(cleanupCtx); err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("leave PF armed; pin cleanup failed: %w", err))
				return
			}
			if err := gate.Disarm(cleanupCtx); err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("PF anchor cleanup: %w", err))
			}
		}()
		bridges, err := gate.Arm(ctx)
		if err != nil {
			return fmt.Errorf("arm privileged firewall: %w", err)
		}
		log.Printf("sandbox guest bridges %s guarded by root PF helper", bridges)
		driver = apple
	case "firecracker":
		// Guests that survived a daemon kill keep running; the control
		// plane's reconciliation keeps those its ledger still owns.
		firecracker, shutdown, err := startFirecracker(ctx, fc, images, slotNames, *cpus, *memory, control.TemplateShapes(*cpus, *memory, registered.Templates))
		if err != nil {
			return err
		}
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			// Only a clean exit may keep guests (-fc-keep-guests): a lost
			// isolation boundary or any other failure destroys them.
			runErr = errors.Join(runErr, shutdown(cleanupCtx, runErr == nil))
		}()
		driver = firecracker
		// Volumes exist only on a gateway (worker mode refuses the flags).
		if *fc.volumeBudgetMiB != 0 {
			var ok bool
			if volumes, ok = firecracker.(vm.Volumes); !ok {
				return errors.New("this Firecracker driver keeps no volumes")
			}
			log.Printf("Firecracker volumes on: %d MiB each, %d MiB in total", *fc.volumeMiB, *fc.volumeBudgetMiB)
		}
		// Every Firecracker guest can take an egress policy; a sandbox opts
		// in by asking for one. Worker mode builds no control plane.
		var ok bool
		if egressPolicies, ok = firecracker.(vm.EgressPolicies); !ok {
			return errors.New("this Firecracker driver enforces no egress policies")
		}
	}
	var handler http.Handler
	if workerMode {
		server, err := worker.NewServer(driver, workerDeclaration(*driverName, *workerID, control.Declared(*template, *image, registered.Templates), *cpus, *memory, *maxVMs, slotNames), workerKey, *maxTTL)
		if err != nil {
			return err
		}
		handler = server
		// The worker ends every VM at its end time itself, also while the
		// gateway is unreachable; -max-ttl caps that end time.
		reapCtx, stopReap := context.WithCancel(ctx)
		defer stopReap()
		go server.ReapEvery(reapCtx, time.Second)
		log.Printf("serving only the enrolled-worker API for worker %s (%s, %s); VMs end after at most %s", *workerID, *driverName, driverArch(*driverName), *maxTTL)
	} else {
		cfg := control.Config{APIKey: apiKey, Domain: *domain, MaxTTL: *maxTTL, ReadyTimeout: *readyTimeout, PauseRetention: *pauseRetention, Templates: templates, TokenSecret: tokenSecret, Workers: remotes,
			Volumes: volumes, Egress: egressPolicies}
		var local vm.Driver
		if driver != nil {
			local = driver
			cfg.TemplateID, cfg.Image, cfg.WorkerID = *template, *image, *workerID
			cfg.CPUs, cfg.MemoryMiB, cfg.MaxVMs, cfg.Slots, cfg.MaxPaused = *cpus, *memory, *maxVMs, slotNames, *maxPaused
			cfg.Arch, cfg.DriverName = driverArch(*driverName), *driverName
		}
		service, err := control.Open(ctx, *database, local, cfg)
		if err != nil {
			return err
		}
		defer service.Close()
		// SIGUSR1 drains before a restart: new sandboxes are refused until
		// the process exits (docs/compatibility.md).
		drain := make(chan os.Signal, 1)
		signal.Notify(drain, syscall.SIGUSR1)
		defer signal.Stop(drain)
		go func() {
			for {
				select {
				case <-drain:
					service.Drain()
				case <-ctx.Done():
					return
				}
			}
		}()
		guest := &envd.Handler{Driver: service.Guests(), Authorizer: service, Domain: *domain, GatewayHost: *gatewayHost, Closing: ctx.Done()}
		handler = envd.Routes(guest, portProxy(service, *domain, *gatewayHost, *portHosts, *portStreams), service.Handler())
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	guestSubnets := make([]netip.Prefix, len(slots))
	for i, slot := range slots {
		guestSubnets[i] = slot.IPv4
	}
	relayListener, err := openModelRelay(*relayListen, *relayTarget, guestSubnets)
	if err != nil {
		return err
	}
	if relayListener != nil {
		defer relayListener.Close()
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 1 << 20}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	log.Printf("sandboxd listening on %s behind private HTTPS proxy", listener.Addr())
	var relayDone chan error
	if relayListener != nil {
		relayDone = make(chan error, 1)
		go func() { relayDone <- serveModelRelay(ctx, relayListener, *relayTarget, guestSubnets) }()
		log.Printf("model relay listening on %s for %v, forwarding only to %s", relayListener.Addr(), guestSubnets, *relayTarget)
	}
	guardCtx, stopGuard := context.WithCancel(context.Background())
	defer stopGuard()
	guardFailed := make(chan error, 1)
	go func() {
		if driver == nil {
			return // No local VMs: each enrolled worker guards its own isolation.
		}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		// The Firecracker driver also reports a loss the instant the host
		// ruleset changes, not a second later (nil channel otherwise).
		var lost <-chan error
		if events, ok := driver.(interface{ FirewallLost() <-chan error }); ok {
			lost = events.FirewallLost()
		}
		for {
			select {
			case <-guardCtx.Done():
				return
			case err := <-lost:
				guardFailed <- err
				return
			case <-ticker.C:
				checkCtx, cancel := context.WithTimeout(guardCtx, 5*time.Second)
				err := driver.Ready(checkCtx)
				cancel()
				if err != nil && guardCtx.Err() == nil {
					guardFailed <- err
					return
				}
			}
		}
	}()
	select {
	case err := <-guardFailed:
		_ = server.Close()
		return fmt.Errorf("sandbox isolation lost; stopping guest work: %w", err)
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-relayDone:
		_ = server.Close()
		if err == nil && ctx.Err() != nil {
			return nil
		}
		if err == nil {
			return errors.New("model relay stopped unexpectedly")
		}
		return fmt.Errorf("model relay stopped: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		// A stream still open after the grace period (a long exec, a port
		// stream) is cut; that is still a clean exit, which -fc-keep-guests
		// needs to keep its guests.
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("closing connections still open after 15 s: %v", err)
			return server.Close()
		}
		return nil
	}
}

// portProxy is envd.NewProxy with host-based guest port routing and the
// per-sandbox stream cap set.
func portProxy(sandboxes envd.E2BSandboxes, domain, gatewayHost string, portHosts bool, maxStreams int) *envd.Proxy {
	proxy := envd.NewProxy(sandboxes, domain, gatewayHost)
	proxy.PortHosts, proxy.MaxPortStreams = portHosts, maxStreams
	return proxy
}
