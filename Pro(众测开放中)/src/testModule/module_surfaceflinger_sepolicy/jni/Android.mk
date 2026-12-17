LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := module_surfaceflinger_sepolicy

LOCAL_SRC_FILES := \
    ../module_surfaceflinger_sepolicy.cpp \
    ../patch_base.cpp \
    ../patch_avc_denied.cpp \
    ../patch_slow_avc_audit.cpp \
    ../patch_security_compute_av_user.cpp \

KERNEL_MODULE_KIT := $(LOCAL_PATH)/../../kernel_module_kit
LOCAL_C_INCLUDES  += $(KERNEL_MODULE_KIT)/include
LOCAL_LDFLAGS  += $(KERNEL_MODULE_KIT)/lib/libkernel_module_kit_static.a

include $(LOCAL_PATH)/build_macros.mk

include $(BUILD_SHARED_LIBRARY)
