TARGET := iphone:clang:latest:15.0
ARCHS := arm64 arm64e
INSTALL_TARGET_PROCESSES := ShadowTrackerExtra

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := Bench
Bench_FILES := Tweak.mm
Bench_FRAMEWORKS := UIKit Foundation QuartzCore CoreGraphics
Bench_CFLAGS := -fobjc-arc -O2 -std=c++17 -Wno-deprecated-declarations

include $(THEOS_MAKE_PATH)/tweak.mk
