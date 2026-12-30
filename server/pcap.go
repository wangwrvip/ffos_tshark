package main

import (
	"encoding/binary"
	"os"
)

// writeEmptyPcap 生成一个只含 pcap 全局头、0 个包的合法 pcap 文件。
// 用于校验显示过滤器语法（tshark 在编译过滤器后读到 0 个包即正常退出）。
func writeEmptyPcap(path string) error {
	// 标准 pcap 全局头（小端）：
	// magic 0xa1b2c3d4 | version 2.4 | thiszone 0 | sigfigs 0 | snaplen 65535 | network 1 (Ethernet)
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)
	binary.LittleEndian.PutUint32(hdr[20:24], 1)
	return os.WriteFile(path, hdr, 0o600)
}
