#include <CoreServices/CoreServices.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <sys/vnode.h>
#include <time.h>
#include <unistd.h>

#ifndef SF_DATALESS
#define SF_DATALESS 0x40000000
#endif
#ifndef SF_FIRMLINK
#define SF_FIRMLINK 0x00800000
#endif

typedef void (*nocruft_file_stat_cb)(
    void *ctx,
    uint32_t dev,
    uint64_t ino,
    uint32_t nlink,
    uint32_t flags,
    uint64_t physical_bytes,
    uint64_t logical_bytes
);

typedef bool (*nocruft_cancel_cb)(void *ctx);

struct nocruft_dir_stack {
    char **items;
    size_t len;
    size_t cap;
};

static bool nocruft_stack_push(struct nocruft_dir_stack *st, const char *path) {
    if (st->len == st->cap) {
        if (st->cap > SIZE_MAX / 2 / sizeof(char *)) return false;
        size_t new_cap = st->cap ? st->cap * 2 : 64;
        char **next = (char **)realloc(st->items, new_cap * sizeof(char *));
        if (!next) return false;
        st->items = next;
        st->cap = new_cap;
    }
    char *copy = strdup(path);
    if (!copy) return false;
    st->items[st->len++] = copy;
    return true;
}

static bool nocruft_walk_dir_iterative(
    const char *root_path,
    nocruft_file_stat_cb cb,
    void *ctx,
    nocruft_cancel_cb cancelled,
    void *cancel_ctx
) {
    struct attrlist req;
    memset(&req, 0, sizeof(req));
    req.bitmapcount = ATTR_BIT_MAP_COUNT;
    req.commonattr = ATTR_CMN_RETURNED_ATTRS
        | ATTR_CMN_ERROR
        | ATTR_CMN_NAME
        | ATTR_CMN_DEVID
        | ATTR_CMN_OBJTYPE
        | ATTR_CMN_FLAGS
        | ATTR_CMN_FILEID;
    req.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH;
    req.forkattr = ATTR_CMNEXT_PRIVATESIZE;

    const size_t buf_sz = 65536;
    char *buf = (char *)malloc(buf_sz);
    if (!buf) return false;

    struct nocruft_dir_stack stack = { NULL, 0, 0 };
    if (!nocruft_stack_push(&stack, root_path)) {
        free(buf);
        return false;
    }

    bool ok = true;
    while (stack.len > 0) {
        if (cancelled && cancelled(cancel_ctx)) break;
        char *cur_path = stack.items[--stack.len];
        int dirfd = open(cur_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dirfd < 0) {
            if (errno == EMFILE || errno == ENFILE) ok = false;
            free(cur_path);
            if (!ok) break;
            continue;
        }
        struct stat root_st;
        bool have_root_dev = (fstat(dirfd, &root_st) == 0);

        for (;;) {
            if (cancelled && cancelled(cancel_ctx)) break;
            int count = getattrlistbulk(dirfd, &req, buf, buf_sz, FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED);
            if (count == 0) break;
            if (count < 0) {
                if (errno == EINTR) continue;
                if (errno == EACCES || errno == EPERM || errno == ENOENT) {
                    break;
                }
                ok = false;
                break;
            }

            char *cursor = buf;
            char *buf_end = buf + buf_sz;
            for (int i = 0; i < count; i++) {
                if (cancelled && cancelled(cancel_ctx)) break;
                if ((size_t)(buf_end - cursor) < sizeof(uint32_t)) {
                    ok = false;
                    break;
                }
                uint32_t rec_len = 0;
                memcpy(&rec_len, cursor, sizeof(rec_len));
                if (rec_len < sizeof(uint32_t) + sizeof(attribute_set_t)
                    || (size_t)rec_len > (size_t)(buf_end - cursor)) {
                    ok = false;
                    break;
                }
                const char *rec_end = cursor + rec_len;
                const char *p = cursor + sizeof(uint32_t);
                attribute_set_t ret;
                memcpy(&ret, p, sizeof(ret));
                p += sizeof(attribute_set_t);

                uint32_t err = 0;
                if ((ret.commonattr & ATTR_CMN_ERROR) && (size_t)(rec_end - p) >= 4) {
                    memcpy(&err, p, 4);
                    p += 4;
                }
                const char *name = NULL;
                if ((ret.commonattr & ATTR_CMN_NAME) && (size_t)(rec_end - p) >= sizeof(attrreference_t)) {
                    attrreference_t nr;
                    memcpy(&nr, p, sizeof(nr));
                    ptrdiff_t p_off = p - cursor;
                    if (nr.attr_dataoffset >= 0
                        && p_off >= 0
                        && (size_t)p_off + (size_t)nr.attr_dataoffset < rec_len) {
                        const char *cand = cursor + (size_t)p_off + (size_t)nr.attr_dataoffset;
                        if (memchr(cand, '\0', (size_t)(rec_end - cand)) != NULL) {
                            name = cand;
                        }
                    }
                    p += sizeof(attrreference_t);
                }
                dev_t dev = 0;
                if ((ret.commonattr & ATTR_CMN_DEVID) && (size_t)(rec_end - p) >= sizeof(dev_t)) {
                    memcpy(&dev, p, sizeof(dev));
                    p += sizeof(dev_t);
                }
                fsobj_type_t objtype = VREG;
                if ((ret.commonattr & ATTR_CMN_OBJTYPE) && (size_t)(rec_end - p) >= sizeof(fsobj_type_t)) {
                    memcpy(&objtype, p, sizeof(fsobj_type_t));
                    p += sizeof(fsobj_type_t);
                }
                uint32_t flags = 0;
                if ((ret.commonattr & ATTR_CMN_FLAGS) && (size_t)(rec_end - p) >= 4) {
                    memcpy(&flags, p, 4);
                    p += 4;
                }
                uint64_t fileid = 0;
                if ((ret.commonattr & ATTR_CMN_FILEID) && (size_t)(rec_end - p) >= 8) {
                    memcpy(&fileid, p, 8);
                    p += 8;
                }
                uint32_t linkcount = 1;
                if ((ret.fileattr & ATTR_FILE_LINKCOUNT) && (size_t)(rec_end - p) >= 4) {
                    memcpy(&linkcount, p, 4);
                    p += 4;
                }
                int64_t alloc_sz = 0;
                if ((ret.fileattr & ATTR_FILE_ALLOCSIZE) && (size_t)(rec_end - p) >= 8) {
                    memcpy(&alloc_sz, p, 8);
                    p += 8;
                }
                int64_t data_len = 0;
                if ((ret.fileattr & ATTR_FILE_DATALENGTH) && (size_t)(rec_end - p) >= 8) {
                    memcpy(&data_len, p, 8);
                    p += 8;
                }
                int64_t priv_sz = -1;
                bool has_priv = false;
                if ((ret.forkattr & ATTR_CMNEXT_PRIVATESIZE) && (size_t)(rec_end - p) >= 8) {
                    memcpy(&priv_sz, p, 8);
                    p += 8;
                    has_priv = true;
                }

                if (err == 0 && name != NULL && name[0] != '\0') {
                    if (objtype == VDIR) {
                        if (strcmp(name, ".") != 0
                            && strcmp(name, "..") != 0
                            && (flags & SF_FIRMLINK) == 0
                            && (!have_root_dev || dev == root_st.st_dev)) {
                            size_t parent_len = strlen(cur_path);
                            size_t name_len = strlen(name);
                            bool need_slash = (parent_len > 0 && cur_path[parent_len - 1] != '/');
                            char *child_path = (char *)malloc(parent_len + (need_slash ? 1 : 0) + name_len + 1);
                            if (child_path) {
                                memcpy(child_path, cur_path, parent_len);
                                size_t pos = parent_len;
                                if (need_slash) child_path[pos++] = '/';
                                memcpy(child_path + pos, name, name_len + 1);
                                if (!nocruft_stack_push(&stack, child_path)) {
                                    ok = false;
                                }
                                free(child_path);
                            } else {
                                ok = false;
                            }
                        }
                    } else {
                        uint64_t phys = (has_priv && priv_sz >= 0)
                            ? (uint64_t)priv_sz
                            : (alloc_sz > 0 ? (uint64_t)alloc_sz : 0);
                        uint64_t logi = data_len > 0 ? (uint64_t)data_len : 0;
                        cb(ctx, (uint32_t)dev, fileid, linkcount, flags, phys, logi);
                    }
                }
                cursor += rec_len;
            }
            if (!ok) break;
        }
        close(dirfd);
        free(cur_path);
        if (!ok) break;
    }

    while (stack.len > 0) free(stack.items[--stack.len]);
    free(stack.items);
    free(buf);
    return ok;
}

bool nocruft_bulk_measure_dir(
    const char *dir_path,
    nocruft_file_stat_cb cb,
    void *ctx,
    nocruft_cancel_cb cancelled,
    void *cancel_ctx
) {
    if (!dir_path || !cb) return false;
    return nocruft_walk_dir_iterative(dir_path, cb, ctx, cancelled, cancel_ctx);
}

typedef void (*nocruft_fsevent_cb)(void *ctx, const char *path, uint32_t flags);

struct nocruft_fs_ctx {
    nocruft_fsevent_cb cb;
    void *user_ctx;
};

static void nocruft_fs_stream_cb(
    ConstFSEventStreamRef streamRef,
    void *clientCallBackInfo,
    size_t numEvents,
    void *eventPaths,
    const FSEventStreamEventFlags eventFlags[],
    const FSEventStreamEventId eventIds[]
) {
    (void)streamRef;
    (void)eventIds;
    struct nocruft_fs_ctx *fc = (struct nocruft_fs_ctx *)clientCallBackInfo;
    char **paths = (char **)eventPaths;
    for (size_t i = 0; i < numEvents; i++) {
        if (fc && fc->cb && paths[i]) {
            fc->cb(fc->user_ctx, paths[i], (uint32_t)eventFlags[i]);
        }
    }
}

bool nocruft_watch_fsevents_multi(
    const char *const *root_paths,
    size_t root_count,
    double duration_secs,
    nocruft_fsevent_cb cb,
    void *user_ctx
) {
    if (!root_paths || root_count == 0 || !cb) return false;
    CFMutableArrayRef paths = CFArrayCreateMutable(kCFAllocatorDefault, (CFIndex)root_count, &kCFTypeArrayCallBacks);
    if (!paths) return false;
    for (size_t i = 0; i < root_count; i++) {
        if (!root_paths[i]) continue;
        CFStringRef cf_path = CFStringCreateWithCString(kCFAllocatorDefault, root_paths[i], kCFStringEncodingUTF8);
        if (cf_path) {
            CFArrayAppendValue(paths, cf_path);
            CFRelease(cf_path);
        }
    }
    if (CFArrayGetCount(paths) == 0) {
        CFRelease(paths);
        return false;
    }

    struct nocruft_fs_ctx fctx = { cb, user_ctx };
    FSEventStreamContext sctx = { 0, &fctx, NULL, NULL, NULL };
    FSEventStreamRef stream = FSEventStreamCreate(
        kCFAllocatorDefault,
        &nocruft_fs_stream_cb,
        &sctx,
        paths,
        kFSEventStreamEventIdSinceNow,
        0.2,
        kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer
    );
    CFRelease(paths);
    if (!stream) return false;

    dispatch_queue_t fq = dispatch_queue_create("com.nocruft.fsevents", DISPATCH_QUEUE_SERIAL);
    if (!fq) {
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
        return false;
    }
    FSEventStreamSetDispatchQueue(stream, fq);
    if (!FSEventStreamStart(stream)) {
        FSEventStreamInvalidate(stream);
        dispatch_sync(fq, ^{});
        FSEventStreamRelease(stream);
        dispatch_release(fq);
        return false;
    }

    double secs = (isfinite(duration_secs) && duration_secs > 0.0) ? duration_secs : 1.0;
    if (secs > 3600.0) secs = 3600.0;
    struct timespec ts;
    ts.tv_sec = (time_t)secs;
    ts.tv_nsec = (long)((secs - (double)ts.tv_sec) * 1000000000.0);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
    FSEventStreamFlushSync(stream);
    FSEventStreamStop(stream);
    FSEventStreamInvalidate(stream);
    // Drain any in-flight callback on the serial queue before `fctx` leaves the stack.
    dispatch_sync(fq, ^{});
    FSEventStreamRelease(stream);
    dispatch_release(fq);
    return true;
}

uint64_t nocruft_purgeable_estimate(const char *mount_path) {
    if (!mount_path) return 0;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        (const UInt8 *)mount_path,
        (CFIndex)strlen(mount_path),
        true
    );
    if (!url) return 0;
    uint64_t est = CSDiskSpaceGetRecoveryEstimate(url);
    CFRelease(url);
    return est;
}

struct nocruft_recovery_state {
    dispatch_semaphore_t sem;
    int refcount;
    bool ok;
    uint64_t free_after;
};

static void nocruft_recovery_release(struct nocruft_recovery_state *st) {
    if (__sync_sub_and_fetch(&st->refcount, 1) == 0) {
        dispatch_release(st->sem);
        free(st);
    }
}

bool nocruft_start_disk_recovery(const char *mount_path, uint64_t bytes_needed, uint64_t *out_bytes_free) {
    if (!mount_path) return false;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        (const UInt8 *)mount_path,
        (CFIndex)strlen(mount_path),
        true
    );
    if (!url) return false;

    struct nocruft_recovery_state *st = (struct nocruft_recovery_state *)calloc(1, sizeof(*st));
    if (!st) {
        CFRelease(url);
        return false;
    }
    st->sem = dispatch_semaphore_create(0);
    if (!st->sem) {
        free(st);
        CFRelease(url);
        return false;
    }
    st->refcount = 2; // caller + completion block

    CFUUIDRef op_uuid = NULL;
    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
    CSDiskSpaceStartRecovery(url, bytes_needed, kCSDiskSpaceRecoveryOptionNoUI, &op_uuid, q, ^(Boolean succeeded, UInt64 bytesFree, CFErrorRef error) {
        (void)error;
        st->ok = (bool)succeeded;
        st->free_after = (uint64_t)bytesFree;
        dispatch_semaphore_signal(st->sem);
        nocruft_recovery_release(st);
    });

    dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, 120LL * NSEC_PER_SEC);
    long wait_rc = dispatch_semaphore_wait(st->sem, timeout);
    /* shortcut: if Apple's private API never invokes the completion block, `st` stays
       allocated at refcount 1 rather than risking a use-after-free on a late callback. */
    if (wait_rc != 0 && op_uuid) {
        CSDiskSpaceCancelRecovery(op_uuid);
    }
    if (op_uuid) CFRelease(op_uuid);
    CFRelease(url);
    bool ok = (wait_rc == 0) && st->ok;
    uint64_t free_after = (wait_rc == 0) ? st->free_after : 0;
    nocruft_recovery_release(st);
    if (wait_rc != 0) return false;
    if (out_bytes_free) *out_bytes_free = free_after;
    return ok;
}

static int32_t nocruft_fill_codesign_info(
    SecStaticCodeRef static_code,
    SecCodeRef live_code,
    bool check_validity,
    bool check_revocation,
    char *team_buf,
    size_t team_buf_len,
    bool *out_signed,
    bool *out_valid,
    bool *out_revoked,
    bool *out_adhoc,
    bool *out_platform
) {
    CFDictionaryRef info = NULL;
    OSStatus info_st = SecCodeCopySigningInformation(static_code, kSecCSSigningInformation, &info);
    if (info_st != errSecSuccess || !info) {
        return (int32_t)info_st;
    }

    CFStringRef tid = (CFStringRef)CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
    if (tid && CFGetTypeID(tid) == CFStringGetTypeID() && team_buf && team_buf_len > 0) {
        if (!CFStringGetCString(tid, team_buf, (CFIndex)team_buf_len, kCFStringEncodingUTF8)) {
            team_buf[0] = '\0';
        }
    }

    CFNumberRef flags_num = (CFNumberRef)CFDictionaryGetValue(info, kSecCodeInfoFlags);
    uint32_t cs_flags = 0;
    if (flags_num && CFGetTypeID(flags_num) == CFNumberGetTypeID()) {
        int64_t tmp_flags = 0;
        if (CFNumberGetValue(flags_num, kCFNumberSInt64Type, &tmp_flags)) {
            cs_flags = (uint32_t)tmp_flags;
        }
    }
    bool is_adhoc = (cs_flags & kSecCodeSignatureAdhoc) != 0;
    if (out_adhoc) *out_adhoc = is_adhoc;

    CFNumberRef plat_num = (CFNumberRef)CFDictionaryGetValue(info, kSecCodeInfoPlatformIdentifier);
    int32_t plat_id = 0;
    if (plat_num && CFGetTypeID(plat_num) == CFNumberGetTypeID()) {
        CFNumberGetValue(plat_num, kCFNumberSInt32Type, &plat_id);
    }
    if (out_platform) *out_platform = (plat_id != 0);

    bool has_id = CFDictionaryGetValue(info, kSecCodeInfoIdentifier) != NULL;
    if (out_signed) *out_signed = (tid != NULL) || is_adhoc || has_id || (plat_id != 0);
    CFRelease(info);

    OSStatus val_st = errSecSuccess;
    if (check_validity) {
        SecCSFlags vflags = live_code ? 0 : (SecCSFlags)kSecCSCheckAllArchitectures;
        if (check_revocation) {
            vflags |= (SecCSFlags)kSecCSEnforceRevocationChecks;
        } else {
            vflags |= (SecCSFlags)kSecCSNoNetworkAccess;
        }
        if (live_code) {
            val_st = SecCodeCheckValidityWithErrors(live_code, vflags, NULL, NULL);
        } else {
            val_st = SecStaticCodeCheckValidityWithErrors(static_code, vflags, NULL, NULL);
        }
        if (out_valid) *out_valid = (val_st == errSecSuccess);
        if (out_revoked) {
            *out_revoked = (val_st == errSecCertificateRevoked || val_st == errSecCSRevokedNotarization);
        }
    }
    return (int32_t)val_st;
}

int32_t nocruft_codesign_inspect(
    const char *path,
    bool check_validity,
    bool check_revocation,
    char *team_buf,
    size_t team_buf_len,
    bool *out_signed,
    bool *out_valid,
    bool *out_revoked,
    bool *out_adhoc,
    bool *out_platform
) {
    if (team_buf && team_buf_len > 0) team_buf[0] = '\0';
    if (out_signed) *out_signed = false;
    if (out_valid) *out_valid = false;
    if (out_revoked) *out_revoked = false;
    if (out_adhoc) *out_adhoc = false;
    if (out_platform) *out_platform = false;
    if (!path) return errSecCSObjectRequired;

    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault, (const UInt8 *)path, (CFIndex)strlen(path), false
    );
    if (!url) return errSecCSInvalidObjectRef;

    SecStaticCodeRef code = NULL;
    OSStatus st = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
    CFRelease(url);
    if (st != errSecSuccess || !code) {
        return (int32_t)st;
    }

    int32_t res = nocruft_fill_codesign_info(
        code, NULL, check_validity, check_revocation,
        team_buf, team_buf_len, out_signed, out_valid, out_revoked, out_adhoc, out_platform
    );
    CFRelease(code);
    return res;
}

int32_t nocruft_codesign_inspect_audit_token(
    const uint32_t token[8],
    bool check_validity,
    bool check_revocation,
    char *team_buf,
    size_t team_buf_len,
    bool *out_signed,
    bool *out_valid,
    bool *out_revoked,
    bool *out_adhoc,
    bool *out_platform
) {
    if (team_buf && team_buf_len > 0) team_buf[0] = '\0';
    if (out_signed) *out_signed = false;
    if (out_valid) *out_valid = false;
    if (out_revoked) *out_revoked = false;
    if (out_adhoc) *out_adhoc = false;
    if (out_platform) *out_platform = false;
    if (!token) return errSecCSObjectRequired;

    CFDataRef tok_data = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)token, 32);
    if (!tok_data) return errSecCSInvalidObjectRef;
    const void *keys[1] = { kSecGuestAttributeAudit };
    const void *vals[1] = { tok_data };
    CFDictionaryRef attrs = CFDictionaryCreate(
        kCFAllocatorDefault, keys, vals, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks
    );
    CFRelease(tok_data);
    if (!attrs) return errSecCSInvalidObjectRef;

    SecCodeRef guest = NULL;
    OSStatus st = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &guest);
    CFRelease(attrs);
    if (st != errSecSuccess || !guest) {
        return (int32_t)st;
    }

    SecStaticCodeRef scode = NULL;
    OSStatus s_st = SecCodeCopyStaticCode(guest, kSecCSDefaultFlags, &scode);
    if (s_st != errSecSuccess || !scode) {
        CFRelease(guest);
        return (int32_t)s_st;
    }

    int32_t res = nocruft_fill_codesign_info(
        scode, guest, check_validity, check_revocation,
        team_buf, team_buf_len, out_signed, out_valid, out_revoked, out_adhoc, out_platform
    );
    CFRelease(scode);
    CFRelease(guest);
    return res;
}
