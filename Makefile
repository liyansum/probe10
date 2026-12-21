NAME := probe
OUT := build/probe.dylib
SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC := $(shell xcrun --sdk iphoneos -f clang)
ARCH := arm64
MIN_IOS := 14.0
SRCS := $(wildcard src/*.m)
HEADERS := $(wildcard src/*.h)

CFLAGS := -fobjc-arc -O2 -g0 -Wall \
	-Wno-deprecated-declarations -Wno-unused-function -Wno-unused-variable \
	-Wno-nullability-completeness -Wno-unguarded-availability-new \
	-miphoneos-version-min=$(MIN_IOS) -isysroot $(SDK) -arch $(ARCH) -Isrc
LDFLAGS := -dynamiclib -install_name @rpath/probe.dylib \
	-framework Foundation -framework UIKit -framework CoreGraphics \
	-framework QuartzCore -framework CoreLocation -framework AVFoundation \
	-framework Security

all: $(OUT)

$(OUT): $(SRCS) $(HEADERS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o $(OUT)

clean:
	rm -rf build

.PHONY: all clean
