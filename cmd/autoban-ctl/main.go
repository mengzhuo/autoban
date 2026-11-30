package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mengzhuo/autoban/internal/api"
	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/engine"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("autoban-ctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFlag := fs.String("config", "", "comma-separated configuration directories")
	socketFlag := fs.String("socket", "", "control socket path")
	timeout := fs.Duration("timeout", 30*time.Second, "control socket timeout")
	jsonOut := fs.Bool("json", false, "print raw JSON")
	version := fs.Bool("version", false, "print client version")
	fs.Usage = func() { usage(fs, stderr) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *version {
		_, _ = fmt.Fprintf(stdout, "autoban-ctl %s\n", engine.Version)
		return 0
	}
	rest := fs.Args()
	if len(rest) == 0 {
		usage(fs, stderr)
		return 2
	}
	socket := *socketFlag
	if socket == "" {
		socket = resolveSocket(*configFlag)
	}
	client := api.NewClient(socket)
	client.Timeout = *timeout

	if err := run(client, rest, *jsonOut, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "autoban-ctl: %v\n", err)
		return 1
	}
	return 0
}

func usage(fs *flag.FlagSet, w io.Writer) {
	_, _ = fmt.Fprintf(w, `Usage: autoban-ctl [options] <command> [args]

Commands:
  status [jail]              show server or jail status
  banned <jail>              list banned IPs
  failures <jail>            list hosts with failures
  start <jail>               start a jail
  stop [jail]                stop a jail, or the whole server
  restart <jail>             restart a jail
  banip <jail> <ip>          ban an IP manually
  unbanip <jail> <ip>        unban an IP
  flush <jail>               remove all bans in a jail
  get <jail> <option>        read a runtime option
  set <jail> <option> <val>  change a runtime option
  reload                     reload configuration
  ping                       check that the server is alive
  version                    show server version

Options:
`)
	if fs != nil {
		fs.SetOutput(w)
		fs.PrintDefaults()
	}
}

func resolveSocket(configFlag string) string {
	dirs := config.DefaultConfigDirs()
	if strings.TrimSpace(configFlag) != "" {
		dirs = nil
		for _, p := range strings.Split(configFlag, ",") {
			if p = strings.TrimSpace(p); p != "" {
				dirs = append(dirs, p)
			}
		}
	}
	if g, err := config.LoadGlobal(dirs); err == nil && g.Socket != "" {
		return g.Socket
	}
	return "/run/autoban/autoban.sock"
}

func run(c *api.Client, args []string, jsonOut bool, w io.Writer) error {
	cmd := strings.ToLower(args[0])
	rest := args[1:]
	switch cmd {
	case "ping":
		var out api.Pong
		if err := c.Do(api.Request{Cmd: "ping"}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		_, _ = fmt.Fprintln(w, "pong")
		return nil
	case "version":
		var out api.Value
		if err := c.Do(api.Request{Cmd: "version"}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		_, _ = fmt.Fprintf(w, "autoban %s\n", out.Value)
		return nil
	case "status":
		if len(rest) > 0 {
			var out api.JailStatus
			if err := c.Do(api.Request{Cmd: "status", Jail: rest[0]}, &out); err != nil {
				return err
			}
			if jsonOut {
				return printJSON(w, out)
			}
			printJailStatus(w, out)
			return nil
		}
		var out api.ServerStatus
		if err := c.Do(api.Request{Cmd: "status"}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		printServerStatus(w, out)
		return nil
	case "banned":
		if len(rest) < 1 {
			return fmt.Errorf("banned requires a jail name")
		}
		var out []api.BanInfo
		if err := c.Do(api.Request{Cmd: "jail.banned", Jail: rest[0]}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		printBanned(w, out)
		return nil
	case "failures":
		if len(rest) < 1 {
			return fmt.Errorf("failures requires a jail name")
		}
		var out []api.FailureInfo
		if err := c.Do(api.Request{Cmd: "jail.failures", Jail: rest[0]}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		printFailures(w, out)
		return nil
	case "start":
		if len(rest) < 1 {
			return fmt.Errorf("start requires a jail name")
		}
		return message(c, api.Request{Cmd: "jail.start", Jail: rest[0]}, jsonOut, w)
	case "stop":
		if len(rest) > 0 {
			return message(c, api.Request{Cmd: "jail.stop", Jail: rest[0]}, jsonOut, w)
		}
		return message(c, api.Request{Cmd: "stop"}, jsonOut, w)
	case "restart":
		if len(rest) < 1 {
			return fmt.Errorf("restart requires a jail name")
		}
		return message(c, api.Request{Cmd: "jail.restart", Jail: rest[0]}, jsonOut, w)
	case "banip":
		if len(rest) < 2 {
			return fmt.Errorf("banip requires a jail and an IP")
		}
		var out api.BanInfo
		if err := c.Do(api.Request{Cmd: "jail.banip", Jail: rest[0], Args: []string{rest[1]}}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		_, _ = fmt.Fprintf(w, "Banned %s in %s until %s\n", out.IP, rest[0], formatUntil(out))
		return nil
	case "unbanip":
		if len(rest) < 2 {
			return fmt.Errorf("unbanip requires a jail and an IP")
		}
		return message(c, api.Request{Cmd: "jail.unbanip", Jail: rest[0], Args: []string{rest[1]}}, jsonOut, w)
	case "flush":
		if len(rest) < 1 {
			return fmt.Errorf("flush requires a jail name")
		}
		return message(c, api.Request{Cmd: "jail.flush", Jail: rest[0]}, jsonOut, w)
	case "get":
		if len(rest) < 2 {
			return fmt.Errorf("get requires a jail and an option")
		}
		var out api.Value
		if err := c.Do(api.Request{Cmd: "jail.get", Jail: rest[0], Args: []string{rest[1]}}, &out); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(w, out)
		}
		_, _ = fmt.Fprintln(w, out.Value)
		return nil
	case "set":
		if len(rest) < 3 {
			return fmt.Errorf("set requires a jail, an option and a value")
		}
		return message(c, api.Request{Cmd: "jail.set", Jail: rest[0], Args: append([]string{rest[1]}, rest[2:]...)}, jsonOut, w)
	case "reload":
		return message(c, api.Request{Cmd: "reload"}, jsonOut, w)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func message(c *api.Client, req api.Request, jsonOut bool, w io.Writer) error {
	var out api.Message
	if err := c.Do(req, &out); err != nil {
		return err
	}
	if jsonOut {
		return printJSON(w, out)
	}
	_, _ = fmt.Fprintln(w, out.Message)
	return nil
}

func printJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w, string(b))
	return nil
}

func printServerStatus(w io.Writer, st api.ServerStatus) {
	_, _ = fmt.Fprintln(w, "Status")
	_, _ = fmt.Fprintf(w, "|- Version: %s\n", st.Version)
	_, _ = fmt.Fprintf(w, "|- Number of jail: %d\n", st.JailCount)
	if len(st.Jails) == 0 {
		_, _ = fmt.Fprintln(w, "`- Jail list:")
		return
	}
	_, _ = fmt.Fprintf(w, "`- Jail list: %s\n", strings.Join(st.Jails, ", "))
}

func printJailStatus(w io.Writer, st api.JailStatus) {
	suffix := ""
	if !st.Started {
		suffix = " (stopped)"
	}
	_, _ = fmt.Fprintf(w, "Status for the jail: %s%s\n", st.Name, suffix)
	_, _ = fmt.Fprintln(w, "|- Filter")
	_, _ = fmt.Fprintf(w, "|  |- Currently failed: %d\n", st.CurrentlyFailed)
	_, _ = fmt.Fprintf(w, "|  |- Total failed: %d\n", st.TotalFailed)
	if len(st.FilterWarnings) > 0 {
		_, _ = fmt.Fprintf(w, "|  |- Warnings: %s\n", strings.Join(st.FilterWarnings, "; "))
	}
	_, _ = fmt.Fprintf(w, "|  `- File list: %s\n", strings.Join(st.Files, ", "))
	_, _ = fmt.Fprintln(w, "`- Actions")
	_, _ = fmt.Fprintf(w, "   |- Currently banned: %d\n", st.CurrentlyBanned)
	_, _ = fmt.Fprintf(w, "   |- Total banned: %d\n", st.TotalBanned)
	if len(st.BannedIPs) == 0 {
		_, _ = fmt.Fprintln(w, "   `- Banned IP list:")
	} else {
		_, _ = fmt.Fprintf(w, "   `- Banned IP list: %s\n", strings.Join(st.BannedIPs, " "))
	}
	_, _ = fmt.Fprintln(w)
	mode := ""
	if st.FilterMode != "" {
		mode = " mode=" + st.FilterMode
	}
	_, _ = fmt.Fprintf(w, "Configuration: filter=%s%s backend=%s maxretry=%d findtime=%s bantime=%s usedns=%s\n",
		st.Filter, mode, st.Backend, st.MaxRetry, time.Duration(st.FindTime)*time.Second, banTimeString(st.BanTime), st.UsedNS)
	_, _ = fmt.Fprintf(w, "Ignore IP: %s\n", strings.Join(st.IgnoreIP, " "))
	_, _ = fmt.Fprintf(w, "Actions: %s\n", strings.Join(st.Actions, ", "))
}

func printBanned(w io.Writer, bans []api.BanInfo) {
	if len(bans) == 0 {
		_, _ = fmt.Fprintln(w, "No banned IPs")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "IP\tBANNED AT\tEXPIRES\tBANTIME\tFAILURES\tCOUNT")
	for _, b := range bans {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\n",
			b.IP, formatTime(b.Start), formatUntil(b), banTimeString(b.Duration), b.Failures, b.BanCount)
	}
	_ = tw.Flush()
}

func printFailures(w io.Writer, fs []api.FailureInfo) {
	if len(fs) == 0 {
		_, _ = fmt.Fprintln(w, "No failures")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "IP\tFAILURES\tFIRST SEEN\tLAST SEEN")
	for _, f := range fs {
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", f.IP, f.Count, formatTime(f.FirstSeen), formatTime(f.LastSeen))
	}
	_ = tw.Flush()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func formatUntil(b api.BanInfo) string {
	if b.Until.IsZero() || b.Duration < 0 {
		return "permanent"
	}
	return formatTime(b.Until)
}

func banTimeString(seconds int64) string {
	if seconds < 0 {
		return "permanent"
	}
	return (time.Duration(seconds) * time.Second).String()
}
