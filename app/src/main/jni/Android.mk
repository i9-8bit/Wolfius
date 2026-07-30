LOCAL_PATH := $(call my-dir)

# libwolfssl.so
include $(CLEAR_VARS)

LOCAL_MODULE := wolfssl
WOLFSSL_ROOT := wolfssl

LOCAL_C_INCLUDES := \
    $(LOCAL_PATH)/$(WOLFSSL_ROOT) \
    $(LOCAL_PATH)/$(WOLFSSL_ROOT)/wolfssl \
    $(LOCAL_PATH)/

LOCAL_CFLAGS := -DWOLFSSL_USER_SETTINGS -std=c99 -O3 -fomit-frame-pointer
LOCAL_LDLIBS := -llog

LOCAL_SRC_FILES := \
    $(WOLFSSL_ROOT)/src/internal.c \
    $(WOLFSSL_ROOT)/src/ssl.c \
    $(WOLFSSL_ROOT)/src/tls.c \
    $(WOLFSSL_ROOT)/src/tls13.c \
    $(WOLFSSL_ROOT)/src/wolfio.c \
    $(WOLFSSL_ROOT)/src/keys.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/aes.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/asn.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/coding.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/ecc.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/error.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/hmac.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/integer.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/logging.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/random.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/rsa.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/sha.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/sha256.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/sha512.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/wc_port.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/memory.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/md5.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/des3.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/dh.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/dsa.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/hash.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/cpuid.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/sp_int.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/kdf.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/wolfmath.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/pwdbased.c \
    $(WOLFSSL_ROOT)/wolfcrypt/src/wc_encrypt.c \
    wolfssl_bridge.c

ifeq ($(TARGET_ARCH_ABI),x86_64)
    LOCAL_SRC_FILES += $(WOLFSSL_ROOT)/wolfcrypt/src/sp_x86_64_asm.S
endif
ifeq ($(TARGET_ARCH_ABI),x86)
    LOCAL_CFLAGS += -msse2
endif
ifeq ($(TARGET_ARCH_ABI),mips)
    LOCAL_CFLAGS += -mips32r2 # NDK defaults to r1, and no real device was that limited.
endif
ifeq ($(TARGET_ARCH_ABI),armeabi-v7a)
    LOCAL_SRC_FILES += $(WOLFSSL_ROOT)/wolfcrypt/src/sp_arm32.c
endif

include $(BUILD_SHARED_LIBRARY)

# lwip_static (Static Library for sharing core lwIP files)
include $(CLEAR_VARS)

LOCAL_MODULE := lwip_static
LWIP_DIR := lwip/src

LOCAL_C_INCLUDES := \
    $(LOCAL_PATH)/ \
    $(LOCAL_PATH)/$(LWIP_DIR)/include

LOCAL_SRC_FILES := \
    $(LWIP_DIR)/core/init.c \
    $(LWIP_DIR)/core/def.c \
    $(LWIP_DIR)/core/dns.c \
    $(LWIP_DIR)/core/inet_chksum.c \
    $(LWIP_DIR)/core/ip.c \
    $(LWIP_DIR)/core/mem.c \
    $(LWIP_DIR)/core/memp.c \
    $(LWIP_DIR)/core/netif.c \
    $(LWIP_DIR)/core/pbuf.c \
    $(LWIP_DIR)/core/stats.c \
    $(LWIP_DIR)/core/sys.c \
    $(LWIP_DIR)/core/tcp.c \
    $(LWIP_DIR)/core/tcp_in.c \
    $(LWIP_DIR)/core/tcp_out.c \
    $(LWIP_DIR)/core/timeouts.c \
    $(LWIP_DIR)/core/udp.c \
    $(LWIP_DIR)/core/ipv4/autoip.c \
    $(LWIP_DIR)/core/ipv4/dhcp.c \
    $(LWIP_DIR)/core/ipv4/etharp.c \
    $(LWIP_DIR)/core/ipv4/icmp.c \
    $(LWIP_DIR)/core/ipv4/igmp.c \
    $(LWIP_DIR)/core/ipv4/ip4.c \
    $(LWIP_DIR)/core/ipv4/ip4_addr.c \
    $(LWIP_DIR)/core/ipv4/ip4_frag.c

LOCAL_CFLAGS := -O3 -std=c99
include $(BUILD_STATIC_LIBRARY)


# liblwip.so (Shared Library containing JNI code)
include $(CLEAR_VARS)

LOCAL_MODULE := lwip
LWIP_DIR := lwip/src

LOCAL_C_INCLUDES := \
    $(LOCAL_PATH)/ \
    $(LOCAL_PATH)/$(LWIP_DIR)/include

LOCAL_SRC_FILES := lwip_bridge.c
LOCAL_STATIC_LIBRARIES := lwip_static
LOCAL_CFLAGS := -O3 -std=c99
LOCAL_LDLIBS := -llog

include $(BUILD_SHARED_LIBRARY)


# pptp_vpn (Self-Contained Executable)
include $(CLEAR_VARS)

LOCAL_MODULE    := pptp_vpn
LWIP_DIR        := lwip/src

LOCAL_C_INCLUDES := \
    $(LOCAL_PATH)/ \
    $(LOCAL_PATH)/$(LWIP_DIR)/include

LOCAL_SRC_FILES := pptp_vpn.c
LOCAL_STATIC_LIBRARIES := lwip_static
LOCAL_CFLAGS    := -std=c99 -O3
LOCAL_LDLIBS    := -llog

include $(BUILD_EXECUTABLE)