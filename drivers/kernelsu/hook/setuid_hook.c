#include <linux/compiler.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/signal.h>
#endif
#include <linux/slab.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/seccomp.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "policy/app_profile.h"
#include "policy/allowlist.h"
#include "policy/app_profile.h"
#include "hook/setuid_hook.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "infra/seccomp_cache.h"
#include "supercall/supercall.h"
#include "hook/hook_manager.h"
#include "feature/kernel_umount.h"
#include "compat/kernel_compat.h"
#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs_def.h>
#include <linux/workqueue.h>
#include "selinux/selinux.h"
#endif // #ifdef CONFIG_KSU_SUSFS

#ifdef CONFIG_KSU_SUSFS
extern struct work_struct susfs_extra_works;

static void ksu_handle_umounted_proc(uid_t new_uid, bool zygote_next)
{
    susfs_set_current_proc_no_su();
    susfs_set_current_proc_umounted();

    /* zygote_next has its own mount namespace handling, leave it alone */
    if (zygote_next)
        susfs_set_current_proc_umounted_for_zygote_next();
    else
        ksu_handle_umount(current_uid().val, new_uid);

    if (!work_pending(&susfs_extra_works))
        schedule_work(&susfs_extra_works);
}

/*
 * Called from the task_fix_setuid LSM hook, so current still has the old cred.
 * Sorts every process zygote specializes into one of: manager, umounted,
 * allowed to su, or never able to su.
 */
int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    bool zygote, zygote_next;

    if (current_uid().val != 0)
        return 0;

    zygote = susfs_is_sid_equal(current_cred(), susfs_zygote_sid);
    zygote_next = susfs_is_sid_equal(current_cred(), susfs_zygote_next_sid);
    if (!zygote && !zygote_next)
        return 0;

    if (is_isolated_process(new_uid)) {
        ksu_handle_umounted_proc(new_uid, zygote_next);
        return 0;
    }

    if (unlikely(is_uid_manager(new_uid))) {
        susfs_clear_current_proc_no_su();
        disable_seccomp();
        pr_info("install fd for manager: %d\n", new_uid);
        ksu_install_fd();
        return 0;
    }

    if (is_appuid(new_uid) && ksu_uid_should_umount(new_uid)) {
        ksu_handle_umounted_proc(new_uid, zygote_next);
        return 0;
    }

    if (ksu_is_allow_uid_for_current(new_uid)) {
        /* zygote may carry the mark already, do not let the app inherit it */
        susfs_clear_current_proc_no_su();
        disable_seccomp();
        return 0;
    }

    susfs_set_current_proc_no_su();
    return 0;
}
#else
int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    // we rely on the fact that zygote always call setresuid(3) with same uids

    pr_info("handle_setresuid from %d to %d\n", old_uid, new_uid);

    if (unlikely(is_uid_manager(new_uid))) {

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        }
#else
		disable_seccomp();
#endif

#ifdef KSU_KPROBES_HOOK
        ksu_set_task_tracepoint_flag(current);
#endif

        pr_info("install fd for manager: %d\n", new_uid);
        ksu_install_fd();
        return 0;
    }

    if (ksu_is_allow_uid_for_current(new_uid)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        }
#else
		disable_seccomp();
#endif

#ifdef KSU_KPROBES_HOOK
		ksu_set_task_tracepoint_flag(current);
#endif
	} else {
#ifdef KSU_KPROBES_HOOK
		ksu_clear_task_tracepoint_flag_if_needed(current);
#endif
    }

    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

    return 0;
}
#endif // #ifdef CONFIG_KSU_SUSFS

void __init ksu_setuid_hook_init(void)
{
	ksu_kernel_umount_init();
}

void __exit ksu_setuid_hook_exit(void)
{
	pr_info("ksu_core_exit\n");
	ksu_kernel_umount_exit();
}