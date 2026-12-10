#include "selinux_protect_record.h"
#include "patch_sel_write_enforce.h"
#include "patch_sel_write_load.h"
#include "kernel_module_kit_umbrella.h"
#include "boot_session_utils.h"
#include "fork_utils.h"

#include <unistd.h>
#include <cstdio>
#include <string>

#define MODULE_ENABLED_PREFIX "【已开启】"
#define MODULE_DEFAULT_DESC MODULE_ENABLED_PREFIX "内核级阻止第三方程序篡改SELinux强制模式及安全策略，开机后30秒保护生效。"
#define MODULE_INITING_DESC "正在启动中，还需要%d秒"
#define MODULE_DELAY_START_SEC 30


static KModErr create_protect_record_kaddr(uint64_t& out_kaddr) {
	out_kaddr = 0;
	RETURN_IF_ERROR(kernel_module::alloc_kernel_mem(sizeof(SelinuxProtectRecord), out_kaddr));
	RETURN_IF_ERROR(kernel_module::fill00_kernel_mem(out_kaddr, sizeof(SelinuxProtectRecord)));
	return KModErr::OK;
}

static KModErr save_protect_records_kaddr(uint64_t record_kaddr) {
	RETURN_IF_ERROR(kernel_module::write_string_disk_storage("protect_boot_session", boot_session_utils::read_boot_session().c_str()));
	return kernel_module::write_uint64_disk_storage("protect_record_kaddr", record_kaddr);
}

static uint64_t read_protect_records_kaddr() {
	const std::string current_session = boot_session_utils::read_boot_session();
	if (!current_session.empty()) {
		std::string saved_session;
		if (is_failed(kernel_module::read_string_disk_storage("protect_boot_session", saved_session))) return 0;
		if (saved_session != current_session) return 0;
	}

	uint64_t record_kaddr = 0;
	kernel_module::read_uint64_disk_storage("protect_record_kaddr", record_kaddr);
	return record_kaddr;
}


static bool get_protect_enforce_toggle() {
	bool enable = true;
	kernel_module::read_bool_disk_storage("protect_selinux_enforce", enable);
	return enable;
}

static bool set_protect_enforce_toggle(bool enable) {
	return is_ok(kernel_module::write_bool_disk_storage("protect_selinux_enforce", enable));
}

static bool get_protect_policy_toggle() {
	bool enable = true;
	kernel_module::read_bool_disk_storage("protect_selinux_policy", enable);
	return enable;
}

static bool set_protect_policy_toggle(bool enable) {
	return is_ok(kernel_module::write_bool_disk_storage("protect_selinux_policy", enable));
}

static uint64_t create_control_kaddr() {
	uint64_t control_kaddr = 0;
	if (is_ok(kernel_module::alloc_kernel_mem(1, control_kaddr))) {
		kernel_module::fill00_kernel_mem(control_kaddr, 1);
	}
	return control_kaddr;
}

static void start_delayed_enable(uint64_t control_kaddr) {
	fork_utils::fork_delayed_task(0, [control_kaddr] {
		int remain_sec = MODULE_DELAY_START_SEC;
		printf("[module_protect_selinux] enable after %d seconds\n", remain_sec);
		for (; remain_sec > 0; --remain_sec) {
			char initing_tips[128] = {};
			snprintf(initing_tips, sizeof(initing_tips), MODULE_INITING_DESC, remain_sec);
			kernel_module::set_current_module_description(initing_tips);
			sleep(1);
		}

		char ch = '\x01';
		KModErr err = kernel_module::write_kernel_mem(control_kaddr, &ch, 1);
		if (!is_ok(err)) {
			printf("[module_protect_selinux] enable switch failed: %s\n", to_string(err).c_str());
			return;
		}
		printf("[module_protect_selinux] enable switch\n");
		kernel_module::set_current_module_description(MODULE_DEFAULT_DESC);
	});
}

static KModErr patch_kernel_handler(uint64_t record_kaddr, uint64_t control_kaddr, bool protect_enforce, bool protect_policy) {
	printf("config: protect_enforce=%d, protect_policy=%d\n", (int)protect_enforce, (int)protect_policy);
	if (!protect_enforce && !protect_policy) {
		printf("all protections disabled, nothing to patch\n");
		return KModErr::OK;
	}

	PatchBase patchBase;
	if (protect_enforce) {
		uint64_t addr = 0;
		RETURN_IF_ERROR(kernel_module::kallsyms_lookup_name("sel_write_enforce", addr));
		printf("sel_write_enforce addr: %p\n", (void*)addr);
		PatchSelWriteEnforce patch(patchBase, addr);
		RETURN_IF_ERROR(patch.patch_sel_write_enforce(record_kaddr + offsetof(SelinuxProtectRecord, enforce_count), control_kaddr));
	} else {
		printf("sel_write_enforce protection disabled, skip\n");
	}

	if (protect_policy) {
		uint64_t addr = 0;
		RETURN_IF_ERROR(kernel_module::kallsyms_lookup_name("sel_write_load", addr));
		printf("sel_write_load addr: %p\n", (void*)addr);
		PatchSelWriteLoad patch(patchBase, addr);
		RETURN_IF_ERROR(patch.patch_sel_write_load(record_kaddr + offsetof(SelinuxProtectRecord, policy_count), control_kaddr));
	} else {
		printf("sel_write_load protection disabled, skip\n");
	}

	return KModErr::OK;
}

int skroot_module_main(const char* root_key, const char* module_private_dir) {
	kernel_module::set_current_module_description(MODULE_DEFAULT_DESC);
	const bool protect_enforce = get_protect_enforce_toggle();
	const bool protect_policy = get_protect_policy_toggle();

	uint64_t control_kaddr = create_control_kaddr();
	if (!control_kaddr) {
		printf("alloc control kaddr failed\n");
		return -1;
	}

	uint64_t record_kaddr = 0;
	KModErr err = create_protect_record_kaddr(record_kaddr);
	if (is_failed(err)) {
		printf("create protect record failed: %s\n", to_string(err).c_str());
		return -1;
	}

	err = patch_kernel_handler(record_kaddr, control_kaddr, protect_enforce, protect_policy);
	if (is_failed(err)) {
		printf("patch_kernel_handler failed: %s\n", to_string(err).c_str());
		return -1;
	}

	err = save_protect_records_kaddr(record_kaddr);
	if (is_failed(err)) {
		printf("save record kaddr failed: %s\n", to_string(err).c_str());
		return -1;
	}

	// 开机后延迟 MODULE_DELAY_START_SEC 秒再打开保护开关
	if (protect_enforce || protect_policy) {
		start_delayed_enable(control_kaddr);
	}
	return 0;
}

static SelinuxProtectRecord read_protect_record() {
	SelinuxProtectRecord record{};
	const uint64_t record_kaddr = read_protect_records_kaddr();
	if (!record_kaddr) return record;
	kernel_module::read_kernel_mem(record_kaddr, &record, sizeof(record));
	return record;
}

// WebUI HTTP服务器回调函数
class MyWebHttpHandler : public kernel_module::WebUIHttpHandler { // HTTP服务器基于civetweb库
public:
	bool handlePost(CivetServer* server, struct mg_connection* conn, const std::string& path, const std::string& body) override {
		std::string resp;
		if (path == "/getProtectEnforce") resp = get_protect_enforce_toggle() ? "1" : "0";
		else if (path == "/setProtectEnforce") resp = set_protect_enforce_toggle(body == "1") ? "OK" : "FAILED";
		else if (path == "/getProtectPolicy") resp = get_protect_policy_toggle() ? "1" : "0";
		else if (path == "/setProtectPolicy") resp = set_protect_policy_toggle(body == "1") ? "OK" : "FAILED";
		else if (path == "/getEnforceCount") resp = std::to_string(read_protect_record().enforce_count);
		else if (path == "/getPolicyCount") resp = std::to_string(read_protect_record().policy_count);
		kernel_module::webui::send_text(conn, 200, resp);
		return true;
	}
};

// SKRoot 模块名片
// 字段说明见 module_descriptor.h
SKROOT_MODULE_NAME("SELinux防篡改保护")
SKROOT_MODULE_VERSION("1.0.0")
SKROOT_MODULE_DESC(MODULE_DEFAULT_DESC)
SKROOT_MODULE_AUTHOR("SKRoot")
SKROOT_MODULE_ID32("bOmimmGtGWPPmMy6oNIl3S9ogqPXal2S")
SKROOT_MODULE_WEB_UI(MyWebHttpHandler)
