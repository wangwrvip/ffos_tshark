APP_ID := com.ffos.tshark
TSHARK_VERSION := 4.2.2
GO ?= go
GOARCH ?= $(shell $(GO) env GOARCH)
GOOS ?= linux
TSHARK_DIR := third_party/tshark/v$(TSHARK_VERSION)/linux-$(GOARCH)

.PHONY: build test pack clean fetch-tshark \
	build-linux-amd64 build-linux-arm64 pack-linux-amd64 pack-linux-arm64

# 下载并解包随包 tshark 运行时（tshark/dumpcap/capinfos/mergecap + 依赖库 + 协议数据）。
# 产物在 third_party/tshark/v4.2.2/linux-<arch>/，构建时复制到 bin/、lib/、share/wireshark/。
fetch-tshark:
	mkdir -p third_party/tshark/v$(TSHARK_VERSION)
	./scripts/fetch-tshark.sh amd64
	./scripts/fetch-tshark.sh arm64

# 本机构建：生成 bin/server，并把随包 tshark 运行时复制到 bin/、lib/、share/wireshark/。
build:
	mkdir -p bin
	@if [ ! -x "$(TSHARK_DIR)/bin/tshark" ] || [ ! -x "$(TSHARK_DIR)/bin/dumpcap" ] || \
	    [ ! -x "$(TSHARK_DIR)/bin/capinfos" ] || [ ! -x "$(TSHARK_DIR)/bin/mergecap" ]; then \
		echo "缺少 $(TSHARK_DIR)/bin/{tshark,dumpcap,capinfos,mergecap}，请先执行 make fetch-tshark" >&2; exit 1; fi
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/server ./server
	cp "$(TSHARK_DIR)/bin/tshark" bin/tshark
	cp "$(TSHARK_DIR)/bin/dumpcap" bin/dumpcap
	cp "$(TSHARK_DIR)/bin/capinfos" bin/capinfos
	cp "$(TSHARK_DIR)/bin/mergecap" bin/mergecap
	chmod 0755 bin/tshark bin/dumpcap bin/capinfos bin/mergecap
	cp "$(TSHARK_DIR)/LICENSE.tshark" LICENSE.tshark
	cp "$(TSHARK_DIR)/LICENSE.wireshark-common" LICENSE.wireshark-common
	@rm -rf lib share/wireshark && mkdir -p lib share/wireshark
	cp -RL "$(TSHARK_DIR)/lib/." lib/
	cp -RL "$(TSHARK_DIR)/share/wireshark/." share/wireshark/

# 单元测试（Go 测试不依赖真实 dumpcap；桩脚本覆盖命令构造与统计解析）。
test:
	CGO_ENABLED=0 $(GO) test ./...

pack: build
	mkdir -p dist
	./scripts/pack-app.sh . dist/$(APP_ID).opkg

clean:
	rm -rf bin dist lib share third_party .tmp

# 隔离目录交叉构建，不覆盖本机 bin/。
build-linux-amd64:
	$(MAKE) build-arch ARCH=amd64

build-linux-arm64:
	$(MAKE) build-arch ARCH=arm64

.PHONY: build-arch
build-arch:
	mkdir -p build/linux-$(ARCH)/bin build/linux-$(ARCH)/lib build/linux-$(ARCH)/share/wireshark
	@if [ ! -x "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/bin/tshark" ]; then \
		echo "缺少 third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/bin/tshark，请先执行 make fetch-tshark" >&2; exit 1; fi
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) $(GO) build -trimpath -o build/linux-$(ARCH)/bin/server ./server
	cp "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/bin/tshark" build/linux-$(ARCH)/bin/tshark
	cp "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/bin/dumpcap" build/linux-$(ARCH)/bin/dumpcap
	cp "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/bin/capinfos" build/linux-$(ARCH)/bin/capinfos
	cp "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/bin/mergecap" build/linux-$(ARCH)/bin/mergecap
	chmod 0755 build/linux-$(ARCH)/bin/*
	cp "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/LICENSE.tshark" build/linux-$(ARCH)/LICENSE.tshark
	cp "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/LICENSE.wireshark-common" build/linux-$(ARCH)/LICENSE.wireshark-common
	cp -RL "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/lib/." build/linux-$(ARCH)/lib/
	cp -RL "third_party/tshark/v$(TSHARK_VERSION)/linux-$(ARCH)/share/wireshark/." build/linux-$(ARCH)/share/wireshark/

pack-linux-amd64: build-linux-amd64
	mkdir -p dist
	./scripts/pack-arch.sh amd64 dist/$(APP_ID)-linux-amd64.opkg

pack-linux-arm64: build-linux-arm64
	mkdir -p dist
	./scripts/pack-arch.sh arm64 dist/$(APP_ID)-linux-arm64.opkg
