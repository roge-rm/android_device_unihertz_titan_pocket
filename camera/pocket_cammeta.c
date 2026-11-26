// SPDX-License-Identifier: Apache-2.0
// Linked into camerahalserver-pocket, which runs the stock camerahalserver.
// Fixes the RAW_SENSOR rows of the stock HAL's static metadata: camera 0
// advertises RAW at 4672x3504 but its min frame and stall durations only have a
// RAW row for 4000x3000, which apps such as GCam reject. An orphan RAW duration
// row (a size with no RAW stream configuration) is rewritten in place to the
// advertised size, with min frame duration 33333333 ns and stall 0, so the entry
// count and buffer layout stay the same. On that camera the JPEG, YUV, PRIVATE
// and YV12 sizes up to the RAW size that list a min frame duration over 50 ms
// get 33333333 ns too, so they show up in getOutputSizes().
//
// The HAL calls sort_camera_metadata() on the static metadata right after
// converting it (MetadataProvider::constructStaticMetadata in
// libmtkcam_metastore.so), so this wraps that call. Bionic's global group is
// the main executable, LD_PRELOADs and libraries flagged DF_1_GLOBAL; this one
// is linked with -z global, so its definition wins for every library loaded
// after the launcher.

#include <android/log.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define TAG "pocket_cammeta"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, TAG, __VA_ARGS__)

// system/media/camera camera_metadata.h
typedef struct camera_metadata camera_metadata_t;
typedef struct {
    size_t index;
    uint32_t tag;
    uint8_t type;
    size_t count;
    union {
        uint8_t *u8;
        int32_t *i32;
        int64_t *i64;
        void *p;
    } data;
} camera_metadata_entry_t;

#define TYPE_INT32 1
#define TYPE_INT64 3
#define SCALER_STREAM_CONFIGS 0xd000a  // android.scaler.availableStreamConfigurations
#define SCALER_MIN_DURATIONS 0xd000b   // android.scaler.availableMinFrameDurations
#define SCALER_STALL_DURATIONS 0xd000c // android.scaler.availableStallDurations
#define FORMAT_RAW_SENSOR 0x20
#define FORMAT_BLOB 0x21
#define DIRECTION_OUTPUT 0
#define MAX_RAW_SIZES 8

typedef int (*sort_fn)(camera_metadata_t *);
typedef int (*find_fn)(camera_metadata_t *, uint32_t, camera_metadata_entry_t *);

static sort_fn real_sort;
static find_fn real_find;
static pthread_once_t once = PTHREAD_ONCE_INIT;

// libcamera_metadata comes from the VNDK and may not be loaded yet when this
// library is, so it is looked up on the first call.
static void resolve(void) {
    void *h = dlopen("libcamera_metadata.so", RTLD_NOW | RTLD_NOLOAD);
    if (!h)
        h = dlopen("libcamera_metadata.so", RTLD_NOW);
    if (h) {
        real_sort = (sort_fn)dlsym(h, "sort_camera_metadata");
        real_find = (find_fn)dlsym(h, "find_camera_metadata_entry");
    }
    if (!real_sort)
        real_sort = (sort_fn)dlsym(RTLD_NEXT, "sort_camera_metadata");
    if (!real_find)
        real_find = (find_fn)dlsym(RTLD_NEXT, "find_camera_metadata_entry");
    if (!real_sort || !real_find)
        LOGW("libcamera_metadata not found, metadata left as is");
}

static int64_t *find_row(int64_t *rows, size_t n, int64_t fmt, int64_t w, int64_t h) {
    for (size_t i = 0; i + 4 <= n; i += 4)
        if (rows[i] == fmt && rows[i + 1] == w && rows[i + 2] == h)
            return rows + i;
    return NULL;
}

static int is_raw_size(const int32_t (*sizes)[2], int count, int64_t w, int64_t h) {
    for (int i = 0; i < count; i++)
        if (sizes[i][0] == w && sizes[i][1] == h)
            return 1;
    return 0;
}

// Camera 0's full-size sensor mode runs at about 30.6 ms a frame. Android treats an output size
// slower than 50 ms as high resolution on a BURST_CAPTURE device and leaves it out of
// getOutputSizes(), so RAW gets this and the sizes below get it where they are slower.
#define RAW_MIN_DURATION_NS 33333333LL
#define SLOW_NS 50000000LL
#define FORMAT_IMPL_DEFINED 0x22
#define FORMAT_YUV_420_888 0x23
#define FORMAT_YV12 0x32315659
static const int64_t speedup_formats[] = {FORMAT_BLOB, FORMAT_IMPL_DEFINED, FORMAT_YUV_420_888,
                                          FORMAT_YV12};

// Returns 1 if an orphan RAW row was rewritten (camera 0).
static int fix_durations(camera_metadata_t *m, uint32_t tag, const char *name,
                         const int32_t (*sizes)[2], int count) {
    camera_metadata_entry_t e;
    if (real_find(m, tag, &e) != 0 || e.type != TYPE_INT64 || e.count % 4)
        return 0;
    int is_min = tag == SCALER_MIN_DURATIONS;
    int64_t *rows = e.data.i64;
    int fixed = 0;
    for (int s = 0; s < count; s++) {
        int64_t w = sizes[s][0], h = sizes[s][1];
        if (find_row(rows, e.count, FORMAT_RAW_SENSOR, w, h))
            continue;
        int64_t *orphan = NULL;
        for (size_t i = 0; i + 4 <= e.count && !orphan; i += 4)
            if (rows[i] == FORMAT_RAW_SENSOR && !is_raw_size(sizes, count, rows[i + 1], rows[i + 2]))
                orphan = rows + i;
        if (!orphan) {
            LOGW("%s: no RAW row for %lldx%lld and no orphan RAW row to take one from", name,
                 (long long)w, (long long)h);
            continue;
        }
        int64_t ns = is_min ? RAW_MIN_DURATION_NS : 0;
        LOGI("%s: RAW %lldx%lld %lld ns replaces RAW %lldx%lld %lld ns", name, (long long)w,
             (long long)h, (long long)ns, (long long)orphan[1], (long long)orphan[2],
             (long long)orphan[3]);
        orphan[1] = w;
        orphan[2] = h;
        orphan[3] = ns;
        fixed = 1;
    }
    if (!fixed || !is_min)
        return fixed;
    // Output sizes the full-size mode covers get the same frame duration when slower than SLOW_NS.
    int64_t maxw = 0, maxh = 0;
    for (int s = 0; s < count; s++) {
        if (sizes[s][0] > maxw)
            maxw = sizes[s][0];
        if (sizes[s][1] > maxh)
            maxh = sizes[s][1];
    }
    for (size_t i = 0; i + 4 <= e.count; i += 4) {
        int64_t *r = rows + i;
        int listed = 0;
        for (size_t f = 0; f < sizeof(speedup_formats) / sizeof(speedup_formats[0]); f++)
            listed |= r[0] == speedup_formats[f];
        if (!listed || r[1] > maxw || r[2] > maxh || r[3] <= SLOW_NS)
            continue;
        LOGI("%s: format 0x%llx %lldx%lld %lld ns -> %lld ns", name, (long long)r[0],
             (long long)r[1], (long long)r[2], (long long)r[3], RAW_MIN_DURATION_NS);
        r[3] = RAW_MIN_DURATION_NS;
    }
    return fixed;
}

static void fix_raw(camera_metadata_t *m) {
    camera_metadata_entry_t e;
    if (real_find(m, SCALER_STREAM_CONFIGS, &e) != 0 || e.type != TYPE_INT32 || e.count % 4)
        return;
    int32_t sizes[MAX_RAW_SIZES][2];
    int count = 0;
    for (size_t i = 0; i + 4 <= e.count && count < MAX_RAW_SIZES; i += 4) {
        const int32_t *r = e.data.i32 + i;
        if (r[0] == FORMAT_RAW_SENSOR && r[3] == DIRECTION_OUTPUT) {
            sizes[count][0] = r[1];
            sizes[count][1] = r[2];
            count++;
        }
    }
    if (!count)
        return;
    fix_durations(m, SCALER_MIN_DURATIONS, "availableMinFrameDurations", sizes, count);
    fix_durations(m, SCALER_STALL_DURATIONS, "availableStallDurations", sizes, count);
}

int sort_camera_metadata(camera_metadata_t *dst) {
    pthread_once(&once, resolve);
    if (!real_sort)
        return -1;
    if (dst && real_find)
        fix_raw(dst);
    return real_sort(dst);
}
