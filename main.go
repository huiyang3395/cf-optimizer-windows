package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const version = "1.0.0"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println("CFOptimizer Windows", version)
			return
		case "scan":
			runCLIScan(os.Args[2:])
			return
		case "carrier":
			info := detectCarrier(context.Background())
			fmt.Printf("出口 IP: %s\n运营商: %s（依据：%s）\nASN: %d 组织: %s\n位置: %s 机房: %s\n%s\n",
				info.IP, firstNonEmpty(info.Carrier, "未识别"), info.DecidedBy,
				info.ASN, info.Org, info.Location, info.Colo, info.Advice)
			for _, s := range info.Sources {
				fmt.Printf("  [%s] %s\n", s.Name, s.Detail)
			}
			return
		case "help", "--help", "-h":
			fmt.Println(`CFOptimizer Windows ` + version + `
双击运行：打开本地界面（扫描/测速/筛选/导出/节点/Telegram/运营商/历史）
命令行：
  CFOptimizer.exe                 打开界面
  CFOptimizer.exe scan --count 1000 --port 443 --out result.csv
  CFOptimizer.exe carrier         检测本机运营商（带依据）
  CFOptimizer.exe version`)
			return
		}
	}

	port := flag.Int("port", 0, "本地界面端口（0=自动）")
	noBrowser := flag.Bool("no-browser", false, "不自动打开浏览器")
	flag.Parse()

	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(*port))
	if err != nil {
		fmt.Println("启动失败：", err)
		fmt.Println("按回车退出")
		fmt.Scanln()
		os.Exit(1)
	}
	url := "http://" + ln.Addr().String() + "/"
	fmt.Println("CFOptimizer Windows", version)
	fmt.Println("界面地址：", url)
	fmt.Println("数据目录：", dataDir())
	fmt.Println("关闭这个窗口即退出程序。")
	if !*noBrowser {
		openBrowser(url)
	}
	http.Serve(ln, routes())
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Start()
}

func runCLIScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	count := fs.Int("count", 1000, "候选 IP 数")
	port := fs.Int("port", 443, "端口")
	conc := fs.Int("concurrency", 200, "并发")
	fine := fs.Int("fine", 20, "串行精测个数")
	out := fs.String("out", "", "导出文件（.csv/.txt/.json）")
	carrier := fs.String("carrier", "auto", "auto/cm/ct/cu")
	fs.Parse(args)

	opts := ScanOptions{
		Source: "official", Count: *count, Ports: []int{*port},
		Concurrency: *conc, Probes: 3, TimeoutMs: 2500, Carrier: *carrier,
		SpeedSource: "auto", CoarseTop: 100, FineTop: *fine,
		CoarseSecs: 1.5, FineSecs: 4, RefreshRange: true,
	}
	opts.normalize()
	state.Running = true
	state.StartedAt = time.Now()
	state.Options = &opts
	done := make(chan struct{})
	go func() {
		runScan(context.Background(), opts, nil)
		close(done)
	}()
	lastLog := 0
	for {
		select {
		case <-done:
			goto finish
		case <-time.After(500 * time.Millisecond):
			state.mu.Lock()
			logs := append([]string(nil), state.Log...)
			state.mu.Unlock()
			for ; lastLog < len(logs); lastLog++ {
				fmt.Println(logs[lastLog])
			}
		}
	}
finish:
	state.mu.Lock()
	results := append([]*Result(nil), state.Results...)
	logs := append([]string(nil), state.Log...)
	state.mu.Unlock()
	for ; lastLog < len(logs); lastLog++ {
		fmt.Println(logs[lastLog])
	}
	usable := filterResults(results, func(r *Result) bool { return r.Connectable && r.Colo != "" })
	sortResults(usable)
	fmt.Printf("\n可用 %d / 候选 %d，前 10：\n", len(usable), len(results))
	for i, r := range usable {
		if i >= 10 {
			break
		}
		fmt.Printf("%2d. %s #%s 延迟 %.0fms 速度 %s 分 %.1f\n",
			i+1, r.Address(), r.Colo, *r.LatencyMs, speedText(r), r.Score)
	}
	if *out != "" {
		format := "txt"
		if strings.HasSuffix(*out, ".csv") {
			format = "csv"
		} else if strings.HasSuffix(*out, ".json") {
			format = "json"
		}
		content, _, _ := exportResults(format, results, "")
		if err := os.WriteFile(*out, []byte(content), 0o644); err != nil {
			fmt.Println("导出失败：", err)
			os.Exit(1)
		}
		fmt.Println("已导出：", *out)
	}
}
