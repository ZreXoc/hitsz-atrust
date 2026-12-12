package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"hitsz-atrust/atrust"
	"hitsz-atrust/webvpn"
)

const usage = `hitsz-atrust — 哈工大（深圳）安校通非官方命令行客户端

用法：hitsz-atrust <命令>
  login [--force]            复用有效会话或扫码登录；--force 重新扫码
  status                     检查安校通会话
  logout                     清除本地会话
  session-path               输出会话文件路径
  webvpn url [--host] URL    离线转换地址；--host 只输出域名
  webvpn test URL            测试原始网址或 WebVPN 链接

HITSZ_WEBVPN_SESSION 指定会话文件的绝对路径。`

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(usage)
		return nil
	}
	switch args[0] {
	case "session-path":
		if len(args) != 1 {
			return errors.New(usage)
		}
		path, err := atrust.SessionPath()
		if err != nil {
			return err
		}
		fmt.Println(path)
		return nil
	case "webvpn":
		if len(args) == 3 && args[1] == "test" {
			return atrust.TestURL(ctx, os.Stdout, args[2])
		}
		if len(args) < 3 || args[1] != "url" {
			return errors.New(usage)
		}
		args = args[2:]
		convert := webvpn.URL
		if args[0] == "--host" {
			convert = webvpn.Host
			args = args[1:]
		}
		if len(args) != 1 {
			return errors.New(usage)
		}
		result, err := convert(args[0])
		if err != nil {
			return err
		}
		fmt.Println(result)
		return nil
	case "login":
		if len(args) > 2 || len(args) == 2 && args[1] != "--force" {
			return errors.New(usage)
		}
		if err := atrust.Login(ctx, os.Stderr, len(args) == 2); err != nil {
			return err
		}
		fmt.Println("安校通登录成功。")
	case "status":
		if len(args) != 1 {
			return errors.New(usage)
		}
		if err := atrust.Status(ctx); err != nil {
			return err
		}
		fmt.Println("安校通会话有效。")
	case "logout":
		if len(args) != 1 {
			return errors.New(usage)
		}
		if err := atrust.Logout(); err != nil {
			return err
		}
		fmt.Println("已清除本地会话。")
		return nil
	default:
		return errors.New(usage)
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if ctx.Err() != nil {
			os.Exit(130)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
