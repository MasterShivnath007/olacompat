export TARGET := iphone:clang:16.5:14.0
export ARCHS = arm64
export DEBUG = 0
export THEOS ?= $(HOME)/theos

INSTALL_TARGET_PROCESSES = Ola

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = OlaCompat
OlaCompat_FILES = Tweak.x
OlaCompat_CFLAGS = -fobjc-arc
OlaCompat_FRAMEWORKS = Foundation UIKit Security

include $(THEOS_MAKE_PATH)/tweak.mk
