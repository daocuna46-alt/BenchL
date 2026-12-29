// Bench — PUBG Mobile overlay.
// Rewrite notes:
//  - Every il2cpp/Unity/UIKit call runs on the process main queue, serialized
//    with the Unity player loop. No worker thread, no off-main UIKit reads.
//  - All per-tick work is bounded: capped targets, capped candidates, time
//    budget, fixed-rate timer with leeway.
//  - Method arity is tracked at resolve time; never invoke with wrong args.
//  - il2cpp array length read as int32 at +0x18 (not uintptr_t; padding safe).
//  - Overlay UIWindow is retained; il2cpp string getters only read via the
//    exported il2cpp_string_length / il2cpp_string_chars helpers.
//  - Resolution retries until complete; once resolved it never half-starts.

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <math.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import "anchors.h"

#if !defined(FIND_OBJECTS_METHOD_ALT)
#define FIND_OBJECTS_METHOD_ALT "FindObjectsOfTypeAll"
#endif

#define SCAN_INTERVAL_MS   300
#define START_DELAY_MS     500
#define RETRY_INTERVAL_MS  1000
#define MAX_ENTS           64
#define MAX_CANDIDATES     128
#define MAX_ARRAY_LEN      1024
#define MAX_NAME_LEN       24
#define FRAME_BUDGET_MS    8.0

// ---------------- il2cpp bridge ----------------

typedef void* (*domain_get_t)(void);
typedef void** (*asm_get_assemblies_t)(void*, size_t*);
typedef void* (*asm_get_image_t)(void*);
typedef void* (*class_from_name_t)(void*, const char*, const char*);
typedef void* (*class_get_method_t)(void*, const char*, int);
typedef void* (*runtime_invoke_t)(void*, void*, void**, void**);
typedef void* (*object_unbox_t)(void*);
typedef void* (*thread_attach_t)(void*);
typedef void* (*class_get_type_t)(void*);
typedef void* (*type_get_object_t)(void*);
typedef uint32_t (*string_length_t)(void*);
typedef uint16_t* (*string_chars_t)(void*);

typedef struct { float x, y, z; } vec3_t;

typedef struct {
    float sx, top, bottom, hp, dist;
    char  name[MAX_NAME_LEN];
} ent_t;

static domain_get_t            p_domain_get;
static asm_get_assemblies_t    p_get_assemblies;
static asm_get_image_t         p_get_image;
static class_from_name_t       p_class_from_name;
static class_get_method_t      p_get_method;
static runtime_invoke_t        p_invoke;
static object_unbox_t          p_unbox;
static thread_attach_t         p_thread_attach;
static class_get_type_t        p_class_get_type;
static type_get_object_t       p_type_get_object;
static string_length_t         p_str_len;
static string_chars_t          p_str_chars;

static void* g_il2cpp_handle;

static void* g_player_class;
static void* g_camera_class;
static void* g_object_class;
static void* g_component_class;
static void* g_transform_class;

static void* m_camera_main;
static void* m_w2s;
static void* m_find_objects;
static void* m_get_transform;
static void* m_get_position;
static void* m_health;
static void* m_name;

static int g_find_arity;
static int g_player_methods_tried;
static int g_thread_attached;

static ent_t   g_ents[MAX_ENTS];
static int     g_ent_count;

static void* find_sym(const char* name) {
    void* p = dlsym(RTLD_DEFAULT, name);
    if (p) return p;
    if (g_il2cpp_handle) {
        p = dlsym(g_il2cpp_handle, name);
        if (p) return p;
    }
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!path) continue;
        void* h = dlopen(path, RTLD_NOLOAD | RTLD_LAZY);
        if (!h) continue;
        p = dlsym(h, name);
        if (p) {
            g_il2cpp_handle = h;
            return p;
        }
        dlclose(h);
    }
    return NULL;
}

static void* find_class(const char* ns, const char* name) {
    if (!p_domain_get || !p_get_assemblies || !p_get_image || !p_class_from_name) return NULL;
    void* domain = p_domain_get();
    if (!domain) return NULL;
    size_t count = 0;
    void** asms = p_get_assemblies(domain, &count);
    if (!asms) return NULL;
    if (count > 4096) count = 4096;
    for (size_t i = 0; i < count; i++) {
        void* img = p_get_image(asms[i]);
        if (!img) continue;
        void* k = p_class_from_name(img, ns, name);
        if (k) return k;
    }
    return NULL;
}

static void* find_method_any(void* klass, const char* const* names, int n) {
    if (!klass || !p_get_method) return NULL;
    for (int i = 0; i < n; i++) {
        void* m = p_get_method(klass, names[i], 0);
        if (m) return m;
    }
    return NULL;
}

static int bench_symbols_ready(void) {
    if (p_domain_get && p_get_assemblies && p_get_image && p_class_from_name &&
        p_get_method && p_invoke && p_unbox && p_class_get_type && p_type_get_object) {
        return 1;
    }
    p_domain_get      = (domain_get_t)find_sym("il2cpp_domain_get");
    p_get_assemblies  = (asm_get_assemblies_t)find_sym("il2cpp_domain_get_assemblies");
    p_get_image       = (asm_get_image_t)find_sym("il2cpp_assembly_get_image");
    p_class_from_name = (class_from_name_t)find_sym("il2cpp_class_from_name");
    p_get_method      = (class_get_method_t)find_sym("il2cpp_class_get_method_from_name");
    p_invoke          = (runtime_invoke_t)find_sym("il2cpp_runtime_invoke");
    p_unbox           = (object_unbox_t)find_sym("il2cpp_object_unbox");
    p_thread_attach   = (thread_attach_t)find_sym("il2cpp_thread_attach");
    p_class_get_type  = (class_get_type_t)find_sym("il2cpp_class_get_type");
    p_type_get_object = (type_get_object_t)find_sym("il2cpp_type_get_object");
    p_str_len         = (string_length_t)find_sym("il2cpp_string_length");
    p_str_chars       = (string_chars_t)find_sym("il2cpp_string_chars");
    return (p_domain_get && p_get_assemblies && p_get_image && p_class_from_name &&
            p_get_method && p_invoke && p_unbox && p_class_get_type &&
            p_type_get_object) ? 1 : 0;
}

// Returns 1 only when every required class and method has been resolved.
// Safe to call repeatedly; each piece is cached independently.
static int bench_try_resolve(void) {
    if (!bench_symbols_ready()) return 0;

    if (!g_thread_attached && p_domain_get && p_thread_attach) {
        void* domain = p_domain_get();
        if (domain) {
            p_thread_attach(domain);
            g_thread_attached = 1;
        }
    }

    if (!g_player_class)    g_player_class    = find_class(PLAYER_CLASS_NS, PLAYER_CLASS_NAME);
    if (!g_camera_class)    g_camera_class    = find_class(CAMERA_NS, CAMERA_CLASS_NAME);
    if (!g_object_class)    g_object_class    = find_class(OBJECT_NS, OBJECT_CLASS_NAME);
    if (!g_component_class) g_component_class = find_class(OBJECT_NS, COMPONENT_CLASS_NAME);
    if (!g_transform_class) g_transform_class = find_class(OBJECT_NS, TRANSFORM_CLASS_NAME);
    if (!g_player_class || !g_camera_class || !g_object_class ||
        !g_component_class || !g_transform_class) {
        return 0;
    }

    if (!m_camera_main) m_camera_main = p_get_method(g_camera_class, CAMERA_MAIN_METHOD, 0);
    if (!m_w2s)         m_w2s         = p_get_method(g_camera_class, CAMERA_W2S_METHOD, 1);

    if (!m_find_objects) {
        m_find_objects = p_get_method(g_object_class, FIND_OBJECTS_METHOD, 1);
        if (m_find_objects) {
            g_find_arity = 1;
        } else {
            m_find_objects = p_get_method(g_object_class, FIND_OBJECTS_METHOD, 2);
            if (m_find_objects) {
                g_find_arity = 2;
            } else {
                m_find_objects = p_get_method(g_object_class, FIND_OBJECTS_METHOD_ALT, 1);
                if (m_find_objects) g_find_arity = 1;
            }
        }
    }

    if (!m_get_transform) m_get_transform = p_get_method(g_component_class, "get_transform", 0);
    if (!m_get_position)  m_get_position  = p_get_method(g_transform_class, "get_position", 0);

    if (!g_player_methods_tried) {
        const char* hpNames[] = HEALTH_GETTERS;
        const char* nmNames[] = NAME_GETTERS;
        m_health = find_method_any(g_player_class, hpNames, (int)(sizeof(hpNames) / sizeof(hpNames[0])));
        if (p_str_len && p_str_chars) {
            m_name = find_method_any(g_player_class, nmNames, (int)(sizeof(nmNames) / sizeof(nmNames[0])));
        }
        g_player_methods_tried = 1;
    }

    if (!m_w2s || !m_find_objects || !m_get_transform || !m_get_position) return 0;
    return 1;
}

// ---------------- invoke helpers (main thread only) ----------------

static int vec3_param_invoke(void* method, void* obj, vec3_t arg, vec3_t* out) {
    if (!method || !p_invoke || !p_unbox) return 0;
    void* params[1] = { &arg };
    void* exc = NULL;
    void* box = p_invoke(method, obj, params, &exc);
    if (!box || exc) return 0;
    void* raw = p_unbox(box);
    if (!raw) return 0;
    memcpy(out, raw, sizeof(vec3_t));
    return 1;
}

static int get_transform_pos(void* comp, vec3_t* out) {
    if (!comp || !m_get_transform || !m_get_position) return 0;
    void* exc = NULL;
    void* tr = p_invoke(m_get_transform, comp, NULL, &exc);
    if (!tr || exc) return 0;
    exc = NULL;
    void* box = p_invoke(m_get_position, tr, NULL, &exc);
    if (!box || exc) return 0;
    void* raw = p_unbox(box);
    if (!raw) return 0;
    memcpy(out, raw, sizeof(vec3_t));
    return 1;
}

static int read_float_getter(void* method, void* obj, float* out) {
    if (!method || !obj) return 0;
    void* exc = NULL;
    void* box = p_invoke(method, obj, NULL, &exc);
    if (!box || exc) return 0;
    void* raw = p_unbox(box);
    if (!raw) return 0;
    memcpy(out, raw, sizeof(float));
    return 1;
}

static void read_name_getter(void* method, void* obj, char* dst, size_t cap) {
    dst[0] = 0;
    if (!method || !obj || !p_str_len || !p_str_chars) return;
    void* exc = NULL;
    void* strObj = p_invoke(method, obj, NULL, &exc);
    if (!strObj || exc) return;
    uint32_t len = p_str_len(strObj);
    if (len == 0 || len > 32) return;
    uint16_t* chars = p_str_chars(strObj);
    if (!chars) return;
    NSString* s = [NSString stringWithCharacters:(const unichar*)chars length:(NSUInteger)len];
    const char* utf8 = s.UTF8String;
    if (!utf8) return;
    strlcpy(dst, utf8, cap);
}

static void* find_objects_by_type(void* typeObj) {
    if (!typeObj || !m_find_objects || !p_invoke) return NULL;
    void* exc = NULL;
    void* arr = NULL;
    if (g_find_arity == 2) {
        uint8_t includeInactive = 0;
        void* params[2] = { typeObj, &includeInactive };
        arr = p_invoke(m_find_objects, NULL, params, &exc);
    } else {
        void* params[1] = { typeObj };
        arr = p_invoke(m_find_objects, NULL, params, &exc);
    }
    if (exc) return NULL;
    return arr;
}

static int32_t array_length(void* arr) {
    if (!arr) return 0;
    int32_t len = *(const int32_t*)((const char*)arr + 0x18);
    if (len < 0 || len > MAX_ARRAY_LEN) return 0;
    return len;
}

// ---------------- overlay view ----------------

@interface BenchOverlay : UIView
@end

@implementation BenchOverlay
- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = UIColor.clearColor;
        self.userInteractionEnabled = NO;
        self.opaque = NO;
    }
    return self;
}
- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    static CGColorRef sRed = NULL, sWhite = NULL, sBarBg = NULL, sBarFg = NULL;
    static UIFont* sFont = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        sRed    = CGColorRetain(UIColor.redColor.CGColor);
        sWhite  = CGColorRetain(UIColor.whiteColor.CGColor);
        sBarBg  = CGColorRetain([UIColor colorWithRed:0.9 green:0.1 blue:0.1 alpha:0.75].CGColor);
        sBarFg  = CGColorRetain([UIColor colorWithRed:0.1 green:0.9 blue:0.2 alpha:0.9].CGColor);
        sFont   = [UIFont systemFontOfSize:9 weight:UIFontWeightSemibold];
    });

    int n = g_ent_count;
    if (n < 0) n = 0;
    if (n > MAX_ENTS) n = MAX_ENTS;
    for (int i = 0; i < n; i++) {
        const ent_t* e = &g_ents[i];
        float h = e->bottom - e->top;
        if (h <= 0.0f) continue;
        float w = h * 0.45f;
        if (w < 14.0f) w = 14.0f;
        if (w > 200.0f) w = 200.0f;

        BOOL low = e->hp >= 0.0f && e->hp < 35.0f;
        CGRect box = CGRectMake(e->sx - w * 0.5f, e->top, w, h);
        CGContextSetStrokeColorWithColor(ctx, low ? sRed : sWhite);
        CGContextSetLineWidth(ctx, 1.5f);
        CGContextStrokeRect(ctx, box);

        float barW = w * 0.9f;
        float hp = e->hp < 0.0f ? 0.0f : (e->hp > 100.0f ? 100.0f : e->hp);
        CGContextSetFillColorWithColor(ctx, sBarBg);
        CGContextFillRect(ctx, CGRectMake(e->sx - barW * 0.5f, e->top - 5.0f, barW, 3.0f));
        CGContextSetFillColorWithColor(ctx, sBarFg);
        CGContextFillRect(ctx, CGRectMake(e->sx - barW * 0.5f, e->top - 5.0f, barW * hp / 100.0f, 3.0f));

        char line[64];
        snprintf(line, sizeof(line), "%s %dm", e->name[0] ? e->name : "?", (int)(e->dist + 0.5f));
        NSString* s = [NSString stringWithUTF8String:line];
        if (!s) continue;
        NSDictionary* attrs = @{ NSFontAttributeName : sFont,
                                 NSForegroundColorAttributeName : (low ? UIColor.redColor : UIColor.whiteColor) };
        [s drawAtPoint:CGPointMake(e->sx - w * 0.5f, e->bottom + 2.0f) withAttributes:attrs];
    }
}
@end

// ---------------- renderer snapshot (main thread only) ----------------

static UIWindow* g_overlayWindow = nil;
static BenchOverlay* g_overlayView = nil;

typedef struct {
    void*  obj;
    vec3_t pos;
    float  dist;
} cand_t;

static cand_t g_cands[MAX_CANDIDATES];

static int build_entities(void) {
    if (!g_player_class || !p_class_get_type || !p_type_get_object || !p_invoke) return 0;

    void* typeObj = p_type_get_object(p_class_get_type(g_player_class));
    if (!typeObj) return 0;
    void* arr = find_objects_by_type(typeObj);
    if (!arr) return 0;
    int32_t len = array_length(arr);
    if (len <= 0) return 0;
    void** items = (void**)((const char*)arr + 0x20);

    // Camera: main camera first, then any active camera.
    void* cam = NULL;
    if (m_camera_main) {
        void* e2 = NULL;
        cam = p_invoke(m_camera_main, NULL, NULL, &e2);
        if (e2) cam = NULL;
    }
    if (!cam && g_camera_class) {
        void* camType = p_type_get_object(p_class_get_type(g_camera_class));
        void* camArr = find_objects_by_type(camType);
        if (camArr) {
            int32_t clen = array_length(camArr);
            if (clen > 0) cam = ((void**)((const char*)camArr + 0x20))[0];
        }
    }
    if (!cam || !m_w2s) return 0;

    vec3_t camPos = { 0.0f, 0.0f, 0.0f };
    if (m_get_transform && m_get_position) {
        get_transform_pos(cam, &camPos);
    }

    // Pass 1: positions + distances for a bounded candidate set.
    int candCount = 0;
    int worst = -1;
    for (int32_t i = 0; i < len; i++) {
        void* obj = items[i];
        if (!obj) continue;
        vec3_t pos;
        if (!get_transform_pos(obj, &pos)) continue;
        if (!isfinite(pos.x) || !isfinite(pos.y) || !isfinite(pos.z)) continue;

        float dx = pos.x - camPos.x;
        float dy = pos.y - camPos.y;
        float dz = pos.z - camPos.z;
        float dist = sqrtf(dx * dx + dy * dy + dz * dz);
        if (!isfinite(dist)) continue;

        if (candCount < MAX_CANDIDATES) {
            cand_t* c = &g_cands[candCount++];
            c->obj = obj;
            c->pos = pos;
            c->dist = dist;
            if (candCount == MAX_CANDIDATES) {
                worst = 0;
                for (int k = 1; k < MAX_CANDIDATES; k++) {
                    if (g_cands[k].dist > g_cands[worst].dist) worst = k;
                }
            }
        } else if (worst >= 0 && dist < g_cands[worst].dist) {
            cand_t* c = &g_cands[worst];
            c->obj = obj;
            c->pos = pos;
            c->dist = dist;
            worst = 0;
            for (int k = 1; k < MAX_CANDIDATES; k++) {
                if (g_cands[k].dist > g_cands[worst].dist) worst = k;
            }
        }
    }
    if (candCount <= 0) return 0;

    // Nearest first so the time budget favours close targets.
    for (int i = 1; i < candCount; i++) {
        cand_t key = g_cands[i];
        int j = i - 1;
        while (j >= 0 && g_cands[j].dist > key.dist) {
            g_cands[j + 1] = g_cands[j];
            j--;
        }
        g_cands[j + 1] = key;
    }

    // Pass 2: project + read optional fields for the nearest MAX_ENTS.
    CGRect screen = UIScreen.mainScreen.bounds;
    float screenW = (float)screen.size.width;
    float screenH = (float)screen.size.height;
    double t0 = CACurrentMediaTime();
    int n = 0;
    for (int c = 0; c < candCount && n < MAX_ENTS; c++) {
        if ((CACurrentMediaTime() - t0) * 1000.0 > FRAME_BUDGET_MS) break;
        void* obj = g_cands[c].obj;
        vec3_t pos = g_cands[c].pos;

        vec3_t head = { pos.x, pos.y + 1.75f, pos.z };
        vec3_t foot = { pos.x, pos.y + 0.05f, pos.z };
        vec3_t sHead, sFoot;
        if (!vec3_param_invoke(m_w2s, cam, head, &sHead)) continue;
        if (!vec3_param_invoke(m_w2s, cam, foot, &sFoot)) continue;
        if (!isfinite(sHead.x) || !isfinite(sHead.y) || !isfinite(sFoot.x) || !isfinite(sFoot.y)) continue;
        if (sHead.z <= 0.0f || sFoot.z <= 0.0f) continue;

        float top = screenH - sHead.y;
        float bottom = screenH - sFoot.y;
        if (bottom <= top) continue;
        float sx = sHead.x;
        if (sx < -200.0f || sx > screenW + 200.0f) continue;

        float hp = -1.0f;
        read_float_getter(m_health, obj, &hp);
        if (!isfinite(hp)) hp = -1.0f;

        ent_t* e = &g_ents[n];
        memset(e, 0, sizeof(*e));
        e->sx = sx;
        e->top = top;
        e->bottom = bottom;
        e->hp = hp;
        e->dist = g_cands[c].dist;
        read_name_getter(m_name, obj, e->name, sizeof(e->name));
        n++;
    }
    return n;
}

static void refresh_entities(void) {
    g_ent_count = build_entities();
    if (g_overlayView) [g_overlayView setNeedsDisplay];
}

// ---------------- overlay install + scheduler (main queue only) ----------------

static void bench_install_overlay(void) {
    if (g_overlayWindow) return;
    UIApplication* app = UIApplication.sharedApplication;
    if (!app) return;

    UIWindow* win = nil;
    if (@available(iOS 13.0, *)) {
        UIWindowScene* scene = nil;
        for (UIScene* sc in app.connectedScenes) {
            if (![sc isKindOfClass:[UIWindowScene class]]) continue;
            if (sc.activationState != UISceneActivationStateForegroundActive) continue;
            scene = (UIWindowScene*)sc;
            break;
        }
        if (!scene) return; // retry on the next tick once a scene is active
        win = [[UIWindow alloc] initWithWindowScene:scene];
    } else {
        win = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    }

    CGRect bounds = UIScreen.mainScreen.bounds;
    win.frame = bounds;
    win.windowLevel = UIWindowLevelAlert + 1.0;
    win.backgroundColor = UIColor.clearColor;
    win.userInteractionEnabled = NO;
    win.opaque = NO;

    UIViewController* root = [[UIViewController alloc] init];
    BenchOverlay* ov = [[BenchOverlay alloc] initWithFrame:bounds];
    ov.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    root.view = ov;
    root.view.backgroundColor = UIColor.clearColor;
    win.rootViewController = root;
    win.hidden = NO;

    g_overlayWindow = win;
    g_overlayView = ov;
}

static dispatch_source_t g_scan_timer = nil;
static int g_boot_started = 0;

static void bench_start_scan_timer(void) {
    if (g_scan_timer) return;
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (!timer) return;
    dispatch_source_set_timer(timer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)START_DELAY_MS * NSEC_PER_MSEC),
                              (uint64_t)SCAN_INTERVAL_MS * NSEC_PER_MSEC,
                              (uint64_t)100 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        if (!g_overlayWindow) bench_install_overlay();
        if (g_overlayWindow) {
            CGRect b = UIScreen.mainScreen.bounds;
            if (!CGRectEqualToRect(g_overlayWindow.frame, b)) {
                g_overlayWindow.frame = b;
                g_overlayView.frame = b;
            }
        }
        refresh_entities();
    });
    g_scan_timer = timer;
    dispatch_resume(timer);
}

static void bench_boot_tick(void) {
    if (g_scan_timer) return;
    if (!bench_try_resolve()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)RETRY_INTERVAL_MS * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            bench_boot_tick();
        });
        return;
    }
    bench_start_scan_timer();
}

static void bench_boot(void) {
    if (g_boot_started) return;
    g_boot_started = 1;
    bench_boot_tick();
}

__attribute__((constructor)) static void bench_init(void) {
    // Constructor runs on whatever thread dlopen used; only hand off to main.
    dispatch_async(dispatch_get_main_queue(), ^{
        bench_boot();
    });
}
