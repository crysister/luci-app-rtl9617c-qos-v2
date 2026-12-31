# SPDX-License-Identifier: GPL-2.0-or-later
ifeq ($(BUILD_DPI)$(BUILD_CONNLIMIT),)
BUILD_DPI := 1
BUILD_CONNLIMIT := 1
endif

ifneq ($(BUILD_DPI),)
obj-m += rtl9617c-dpi.o
rtl9617c-dpi-y := dpi_main.o dpi_parse.o dpi_proc.o
endif

ifneq ($(BUILD_CONNLIMIT),)
obj-m += rtl9617c-connlimit.o
rtl9617c-connlimit-y := rtl9617c_connlimit.o
endif

ccflags-y += -Wall
