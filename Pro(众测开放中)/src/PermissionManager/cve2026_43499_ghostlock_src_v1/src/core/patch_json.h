#ifndef PATCH_JSON_H_
#define PATCH_JSON_H_


static char g_patch_json[8192] = {0};

static char g_root_script_path[1024] = {0};

/* Done marker the root-side wrapper sh echoes after the script finishes.
 * Must stay identical to GuideScripts.DONE_MARKER in the app. */
#define GHOST_DONE_MARKER "__SKROOT_HOTLOAD_DONE__"

#endif /* PATCH_JSON_H_ */