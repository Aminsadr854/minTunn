// mintunn is the management CLI: interactive menu, web panel and helper commands.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mintunn/pkg/agent"
	"mintunn/pkg/catalog"
	"mintunn/pkg/cli"
	"mintunn/pkg/conntest"
	"mintunn/pkg/localproxy"
	"mintunn/pkg/speedtest"
	"mintunn/pkg/tunnel"
	"mintunn/pkg/version"
	"mintunn/pkg/webpanel"
)

var storeDir = cli.StoreDir

func main() {
	if len(os.Args) < 2 {
		cli.RunInteractiveMenu()
		return
	}
	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]
	switch cmd {
	case "menu":
		cli.RunInteractiveMenu()

	case "status", "list":
		cli.StatusTable()

	case "up", "restart", "down", "link":
		if len(args) != 1 {
			log.Fatalf("usage: mintunn %s <name>", cmd)
		}
		tunnelCommand(cmd, args[0])

	case "set-peer":
		setPeerCommand(args)

	case "set-profile":
		setProfileCommand(args)

	case "apply-link":
		if len(args) != 1 {
			log.Fatal("usage: mintunn apply-link 'mintunn://...'  |  mintunn apply-link -")
		}
		link := args[0]
		if link == "-" {
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
			if err != nil {
				log.Fatalf("read setup link from stdin: %v", err)
			}
			link = strings.TrimSpace(string(b))
			if link == "" {
				log.Fatal("empty setup link on stdin")
			}
		}
		applyLink(link)

	case "conntest":
		fs := flag.NewFlagSet("conntest", flag.ExitOnError)
		only := fs.String("only", "", "test only these methods, comma separated (e.g. udp,udpmux,icmp)")
		newOnly := fs.Bool("new", false, "test only the methods new in 2.0")
		_ = fs.Parse(args)
		if fs.NArg() != 1 {
			log.Fatal("usage: mintunn conntest [-new | -only m1,m2] 'mintunn-test://...'   (get the link with: mintunn conntest-server on the iran server)")
		}
		var methods []string
		if *newOnly {
			methods = slices.Clone(conntest.NewMethods)
		}
		methods = append(methods, cli.SplitMethods(*only)...)
		if err := cli.RunConnTest(fs.Arg(0), methods); err != nil {
			log.Fatal(err)
		}

	case "conntest-server":
		if len(args) > 1 {
			log.Fatal("usage: mintunn conntest-server [ip]")
		}
		host := ""
		if len(args) == 1 {
			host = args[0]
		}
		cli.ConnTestServer(host)

	case "linktest":
		fs := flag.NewFlagSet("linktest", flag.ExitOnError)
		port := fs.Int("port", speedtest.DefaultSpeedPort, "responder port")
		_ = fs.Parse(args)
		if fs.NArg() != 1 {
			log.Fatal("usage: mintunn linktest [-port N] <host>")
		}
		if *port < 1 || *port > 65535 {
			log.Fatalf("invalid port %d (must be 1..65535)", *port)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		fmt.Print(speedtest.Format(speedtest.Run(ctx, net.JoinHostPort(fs.Arg(0), strconv.Itoa(*port)), 20)))

	case "speedtest-server":
		fs := flag.NewFlagSet("speedtest-server", flag.ExitOnError)
		port := fs.Int("port", speedtest.DefaultSpeedPort, "TCP port to listen on")
		_ = fs.Parse(args)
		if fs.NArg() != 0 {
			log.Fatal("usage: mintunn speedtest-server [-port N]")
		}
		if *port < 1 || *port > 65535 {
			log.Fatalf("invalid port %d (must be 1..65535)", *port)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		addr, stopServer, err := speedtest.StartServer(fmt.Sprintf(":%d", *port))
		if err != nil {
			log.Fatal(err)
		}
		defer stopServer()
		log.Printf("link test responder listening on %s", addr)
		<-ctx.Done()

	case "catalog", "methods":
		showAll := len(args) > 0 && (args[0] == "-all" || args[0] == "--all")
		for _, m := range catalog.Methods {
			if m.Legacy && !showAll {
				continue
			}
			tag := ""
			if m.Legacy {
				tag = " [legacy]"
			}
			fmt.Printf("%2d  %-13s %-10s %s%s\n", m.ID, m.Name, m.Family, m.Title, tag)
		}

	case "panel":
		fs := flag.NewFlagSet("panel", flag.ExitOnError)
		port := fs.Int("port", 0, "listen port (default: the port saved in state.json)")
		_ = fs.Parse(args)
		if fs.NArg() != 0 {
			log.Fatal("usage: mintunn panel [-port N]")
		}
		if *port < 0 || *port > 65535 {
			log.Fatalf("invalid port %d (must be 1..65535)", *port)
		}
		st, err := catalog.LoadStore(storeDir)
		if err != nil {
			log.Fatal(err)
		}
		if *port == 0 {
			*port = st.PanelPort
		}
		if *port < 1 || *port > 65535 {
			log.Fatalf("invalid panel port %d (must be 1..65535)", *port)
		}
		srv := webpanel.NewServer(storeDir, fmt.Sprintf(":%d", *port))
		address, err := webpanel.PanelURL(storeDir, "<server-ip>", *port)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		log.Printf("web panel on %s", address)
		if err := srv.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}

	case "restart-all":
		ok, failed := cli.RestartAll()
		fmt.Printf("restarted %d tunnels (%d failed)\n", ok, failed)
		if failed > 0 {
			os.Exit(1)
		}

	case "agent":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		agent.Run(ctx, cli.StoreDir)

	case "proxy-serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := localproxy.Run(ctx); err != nil {
			log.Fatal(err)
		}

	case "optimize":
		if err := tunnel.Optimize(); err != nil {
			log.Fatal(err)
		}

	case "version", "-v", "--version":
		fmt.Println("mintunn", version.Version)

	case "help", "-h", "--help":
		printUsage(os.Stdout)

	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage(os.Stderr)
		os.Exit(2)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mintunn [command]

  (no command)                 interactive menu
  status                       tunnel table with state and traffic
  up|restart|down <name>       start, restart or stop a tunnel
  set-peer <name> <ip>         change peer IP (Iran IP on Kharej / Kharej IP on Iran) and restart
  set-peer -all <old> <new>    replace peer IP on every tunnel matching <old> and restart
  set-profile <name> <tier>    switch performance profile (auto | eco | turbo | hyper) and restart
  link <name>                  print the setup link for the other server
  apply-link 'mintunn://...'   create and start the tunnel from a link (use '-' to read from stdin)
  conntest-server [ip]         iran side of the connection test: prints a link
  conntest [-new|-only a,b] 'mintunn-test://…'  kharej side: which methods pass, speed, recommendation
  linktest [-port N] <host>    latency, loss and speed to <host>
  speedtest-server [-port N]   responder for linktest (default 7711/tcp)
  panel [-port N]              run the web panel in the foreground
  restart-all                  restart every tunnel (Auto Refresh runs this)
  agent                        benchmark responder and failover (its service runs this)
  proxy-serve                  run the built-in SOCKS5/HTTP proxy (its service runs this)
  optimize                     apply BBR and buffer tuning
  catalog                      list tunnel methods
  version
  help
`)
}

func tunnelCommand(cmd, name string) {
	if err := runTunnelCommand(cmd, name); err != nil {
		log.Fatal(err)
	}
}

func runTunnelCommand(cmd, name string) error {
	cmd = strings.ToLower(cmd)
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		return err
	}
	tc, ok := st.Find(name)
	if !ok {
		return fmt.Errorf("tunnel %q not found", name)
	}
	switch cmd {
	case "up", "restart":
		return tunnel.Apply(tc)
	case "down":
		return tunnel.Stop(tc)
	case "link":
		link, err := catalog.EncodeSetupLink(tc)
		if err != nil {
			return err
		}
		fmt.Println(link)
		if cmdLine := catalog.OneLineInstallCommand(link); cmdLine != "" {
			fmt.Println("\n# One-line install & connect on the other server:\n" + cmdLine)
		}
		if mk := tunnel.MikroTik(tc); mk != "" {
			fmt.Println("\n# MikroTik peer (RouterOS 7):\n" + mk)
		}
		return nil
	default:
		return fmt.Errorf("unknown tunnel command %q", cmd)
	}
}

func setPeerCommand(args []string) {
	fs := flag.NewFlagSet("set-peer", flag.ExitOnError)
	all := fs.Bool("all", false, "replace peer IP on all tunnels currently matching <old-ip>")
	_ = fs.Parse(args)
	if fs.NArg() != 2 {
		log.Fatal("usage: mintunn set-peer <name> <new-ip>  |  mintunn set-peer -all <old-ip> <new-ip>")
	}
	// tunnel.UpdatePeer and tunnel.UpdatePeerMatching acquire catalog.WithStoreLock
	// internally and reload state.json under the lock.
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		log.Fatal(err)
	}
	if *all {
		oldIP, newIP := fs.Arg(0), fs.Arg(1)
		updated, updateErr := tunnel.UpdatePeerMatching(st, oldIP, newIP, "")
		var failed int
		for _, tc := range updated {
			if err := tunnel.Apply(tc); err != nil {
				log.Printf("%s: restart failed: %v", tc.Name, err)
				failed++
			} else {
				fmt.Printf("%s (%s): %s -> %s (restarted)\n", tc.Name, tc.Role, oldIP, tc.RemoteIP)
			}
		}
		if updateErr != nil {
			log.Fatal(updateErr)
		}
		if failed > 0 {
			os.Exit(1)
		}
		return
	}
	name, newIP := fs.Arg(0), fs.Arg(1)
	tc, oldIP, err := tunnel.UpdatePeer(st, name, newIP)
	if err != nil {
		log.Fatal(err)
	}
	if err := tunnel.Apply(tc); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s (%s): %s %s -> %s (restarted)\n", tc.Name, tc.Role, tunnel.PeerRoleLabel(tc.Role), oldIP, tc.RemoteIP)
}

func setProfileCommand(args []string) {
	if len(args) != 2 {
		log.Fatal("usage: mintunn set-profile <name> <auto|eco|turbo|hyper>")
	}
	// tunnel.UpdateProfile acquires catalog.WithStoreLock internally.
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		log.Fatal(err)
	}
	tc, err := tunnel.UpdateProfile(st, args[0], args[1])
	if err != nil {
		log.Fatal(err)
	}
	if err := tunnel.Apply(tc); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s (%s): performance profile -> %s (restarted)\n", tc.Name, tc.Method, tunnel.DisplayProfile(tc))
}

func applyLink(link string) {
	tc, err := catalog.DecodeSetupLink(link)
	if err != nil {
		log.Fatal(err)
	}
	// tunnel.Import acquires catalog.WithStoreLock internally.
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		log.Fatal(err)
	}
	if err := tunnel.Import(st, &tc); err != nil {
		log.Fatal(err)
	}
	if err := tunnel.Apply(tc); err != nil {
		if errors.Is(err, tunnel.ErrStreamPeerIdentityRequired) {
			fmt.Println("Saved. " + err.Error())
			return
		}
		log.Fatal(err)
	}
	cli.PrintTunnelConnected(tc)
	if tc.StreamTLS && tunnel.IsPassivePeer(tc) {
		returnLink, err := catalog.EncodeSetupLink(tc)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("Import this setup link on the dialing server if it needs the listener fingerprint:")
		fmt.Println(returnLink)
	}
}
