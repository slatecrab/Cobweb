package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("NetTrap 已升级为双端分离架构，请使用独立二进制：")
	fmt.Println("  1) 中心管理与分析服务端 (Web + 50006 探针中心): nettrap-server -config /etc/nettrap/server.yaml")
	fmt.Println("  2) 轻量级诱捕探针客户端 (多协议监听 + 本地库):  nettrap-probe  -config /etc/nettrap/probe.yaml")
	os.Exit(0)
}
