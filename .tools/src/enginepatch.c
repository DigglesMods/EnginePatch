/*
 * enginepatch - proxy dsound.dll for Wiggles / Diggles
 *
 * The game loads dsound.dll from its own folder first. This DLL
 *   1. forwards all dsound exports to the real system dsound.dll (loaded on first use),
 *   2. patches the game in memory while it is loaded (before the game code runs).
 * The exe file on disk is never modified.
 *
 * Files in the game folder:
 *   dsound.dll                  this DLL
 *   EnginePatch\catalog.json    where the values are (signatures for CD and Steam/GOG), shipped with the DLL
 *   EnginePatch\mods\*.json     what to set, one file per mod (copied by the mod manager)
 *   enginepatch.log             what was found and changed (rewritten on every start)
 *
 * Mod file (format 1):
 *   { "format": 1,                        required
 *     "require": [ "values" ],            optional; file is skipped if this DLL lacks a feature
 *                                       (known: values, catalog, occurrence, builds - see g_features)
 *     "values": { "<id>": <value> } }     number, numeric string ("$print:VAR") or string
 *     "catalog": [ { entry } ]            optional; own catalog entries (same format as catalog.json),
 *                                       ids of catalog.json cannot be redefined; the same id from several
 *                                       mods must locate the same address, else it is not applied
 *   "hooks", "tclCommands", "calls" are reserved for later versions (ignored now).
 *
 * Catalog (format 1): { "format": 1, "values": [ { "id", "type": int32|int8|cstring, "vanilla",
 *   "locate": { "anchor", "xref": "last"|"first"|N, "window": [from, to], "patterns": [ { "bytes", "at" } ],
 *               "occurrence": n (optional; without it the patterns must match exactly once in the window) },
 *   "builds": { "<TimeDateStamp>_<EntryPoint>": { "rva" } }   fixed address per exe, used if "locate" fails or is missing,
 *   "check": { "tgaPixels": { "dir", "files": [ globs ] } } } ] }
 *   pattern bytes: hex separated by spaces, ?? = any byte, 4? = any low nibble, ?4 = any high nibble;
 *   the window is counted from the end of the 4-byte reference. Mod authors: see the wiki of github.com/DigglesMods/EnginePatch.
 */
#define ENGINEPATCH_VERSION "1.0.0"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ------------------------------------------------------------------ log */
static FILE *g_log;
static void logf_(const char *fmt, ...) {
    va_list ap;
    if (!g_log) return;
    va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fputc('\n', g_log); fflush(g_log);
}

/* ---------------------------------------------------------- image access */
typedef struct { BYTE *start; DWORD size; int exec; } Section;
static BYTE *g_base;
static Section g_sec[32];
static int g_nsec;
static char g_exeid[32];
static DWORD g_imgsize;

static int image_init(void) {
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS *nt;
    IMAGE_SECTION_HEADER *s;
    int i;
    g_base = (BYTE *)GetModuleHandleA(NULL);
    dos = (IMAGE_DOS_HEADER *)g_base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (IMAGE_NT_HEADERS *)(g_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    /* exe id for "builds" entries: link time stamp + entry point, both from the PE header */
    snprintf(g_exeid, sizeof g_exeid, "%08lX_%08lX",
             (unsigned long)nt->FileHeader.TimeDateStamp, (unsigned long)nt->OptionalHeader.AddressOfEntryPoint);
    g_imgsize = nt->OptionalHeader.SizeOfImage;
    s = IMAGE_FIRST_SECTION(nt);
    g_nsec = 0;
    for (i = 0; i < nt->FileHeader.NumberOfSections && g_nsec < 32; i++, s++) {
        DWORD size = s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
        if (!memcmp(s->Name, "UPX", 3)) { logf_("exe is UPX packed - not supported"); return 0; }
        g_sec[g_nsec].start = g_base + s->VirtualAddress;
        g_sec[g_nsec].size = size;
        g_sec[g_nsec].exec = (s->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        g_nsec++;
    }
    return 1;
}

/* all addresses of "\0text\0" (text not a suffix of a longer string) */
static int find_string(const char *text, BYTE **out, int max) {
    size_t n = strlen(text);
    int cnt = 0, i;
    for (i = 0; i < g_nsec; i++) {
        BYTE *p = g_sec[i].start, *end = p + g_sec[i].size - n - 1;
        for (p = p + 1; p < end; p++) {
            if (*p == (BYTE)text[0] && p[-1] == 0 && p[n] == 0 && !memcmp(p, text, n)) {
                if (cnt < max) out[cnt] = p;
                cnt++;
            }
        }
    }
    return cnt;
}

/* code references: 4-byte immediates equal to addr, in executable sections */
static int find_xrefs(BYTE *addr, BYTE **out, int max) {
    DWORD v = (DWORD)(UINT_PTR)addr;
    int cnt = 0, i;
    for (i = 0; i < g_nsec; i++) {
        BYTE *p, *end;
        if (!g_sec[i].exec) continue;
        end = g_sec[i].start + g_sec[i].size - 4;
        for (p = g_sec[i].start; p <= end; p++) {
            if (*(DWORD *)p == v) {
                out[cnt < max ? cnt : max - 1] = p;   /* the last slot always holds the last reference */
                cnt++;
            }
        }
    }
    return cnt;
}

/* ------------------------------------------------------------ patterns */
typedef struct { BYTE val[64], mask[64]; int len; int at; } Pattern;

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int compile_pattern(const char *s, Pattern *p) {
    p->len = 0;
    while (*s) {
        int hi, lo;
        while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
        if (!*s) break;
        if (!s[1] || p->len >= 64) return 0;
        hi = s[0] == '?' ? -2 : hexval(s[0]);
        lo = s[1] == '?' ? -2 : hexval(s[1]);
        if (hi == -1 || lo == -1) return 0;
        p->val[p->len] = (BYTE)(((hi < 0 ? 0 : hi) << 4) | (lo < 0 ? 0 : lo));
        p->mask[p->len] = (BYTE)((hi < 0 ? 0 : 0xF0) | (lo < 0 ? 0 : 0x0F));
        p->len++;
        s += 2;
    }
    return p->len > 0;
}

static int match_at(const BYTE *m, const Pattern *p) {
    int i;
    for (i = 0; i < p->len; i++)
        if ((m[i] & p->mask[i]) != p->val[i]) return 0;
    return 1;
}

/* ---------------------------------------------------------------- json */
/* small JSON reader: whole file -> tree; strings are returned in the game's 8-bit encoding (\u00XX -> byte) */
enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };
typedef struct JNode {
    int type;
    char *key;           /* member name inside an object */
    char *str;
    double num;
    struct JNode *child, *next;
} JNode;
typedef struct { const char *p; const char *err; int line; } JParser;

static JNode *jnew(int type) {
    JNode *n = (JNode *)calloc(1, sizeof *n);
    if (n) n->type = type;
    return n;
}

static void jfree(JNode *n) {
    while (n) {
        JNode *next = n->next;
        jfree(n->child);
        free(n->key);
        free(n->str);
        free(n);
        n = next;
    }
}

static void jskip(JParser *j) {
    for (;;) {
        char c = *j->p;
        if (c == '\n') j->line++;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') j->p++;
        else break;
    }
}

static char *jstring(JParser *j) {          /* j->p is at the opening quote */
    const char *s = ++j->p;
    size_t len = 0;
    char *out, *o;
    while (*s && *s != '"') { if (*s == '\\' && s[1]) s++; s++; len++; }
    if (*s != '"') { j->err = "unterminated string"; return NULL; }
    out = o = (char *)malloc(len + 1);
    if (!out) { j->err = "out of memory"; return NULL; }
    while (*j->p != '"') {
        char c = *j->p++;
        if (c != '\\') { *o++ = c; continue; }
        c = *j->p++;
        switch (c) {
        case 'n': *o++ = '\n'; break;
        case 't': *o++ = '\t'; break;
        case 'r': *o++ = '\r'; break;
        case 'b': *o++ = '\b'; break;
        case 'f': *o++ = '\f'; break;
        case 'u': {
            unsigned v = 0;
            int k;
            for (k = 0; k < 4; k++) {
                int h = hexval(*j->p);
                if (h < 0) { j->err = "bad \\u escape"; free(out); return NULL; }
                v = v * 16 + (unsigned)h;
                j->p++;
            }
            *o++ = v < 256 ? (char)v : '?';
            break;
        }
        default: *o++ = c;             /* \" \\ \/ */
        }
    }
    j->p++;
    *o = 0;
    return out;
}

static JNode *jvalue(JParser *j) {
    JNode *n;
    jskip(j);
    switch (*j->p) {
    case '{':
    case '[': {
        char close = *j->p == '{' ? '}' : ']';
        JNode **tail;
        n = jnew(close == '}' ? J_OBJ : J_ARR);
        if (!n) { j->err = "out of memory"; return NULL; }
        tail = &n->child;
        j->p++;
        jskip(j);
        if (*j->p == close) { j->p++; return n; }
        for (;;) {
            char *key = NULL;
            JNode *c;
            jskip(j);
            if (close == '}') {
                if (*j->p != '"') { j->err = "expected \"name\""; break; }
                if (!(key = jstring(j))) break;
                jskip(j);
                if (*j->p != ':') { free(key); j->err = "expected ':'"; break; }
                j->p++;
            }
            if (!(c = jvalue(j))) { free(key); break; }
            c->key = key;
            *tail = c;
            tail = &c->next;
            jskip(j);
            if (*j->p == ',') { j->p++; continue; }
            if (*j->p == close) { j->p++; return n; }
            j->err = close == '}' ? "expected ',' or '}'" : "expected ',' or ']'";
            break;
        }
        jfree(n);
        return NULL;
    }
    case '"':
        n = jnew(J_STR);
        if (n && !(n->str = jstring(j))) { free(n); return NULL; }
        return n;
    case 't':
        if (!strncmp(j->p, "true", 4)) { j->p += 4; n = jnew(J_BOOL); if (n) n->num = 1; return n; }
        break;
    case 'f':
        if (!strncmp(j->p, "false", 5)) { j->p += 5; return jnew(J_BOOL); }
        break;
    case 'n':
        if (!strncmp(j->p, "null", 4)) { j->p += 4; return jnew(J_NULL); }
        break;
    default:
        if (*j->p == '-' || (*j->p >= '0' && *j->p <= '9')) {
            char *end;
            n = jnew(J_NUM);
            if (n) n->num = strtod(j->p, &end), j->p = end;
            return n;
        }
    }
    j->err = "unexpected character (e.g. a $print: variable without quotes?)";
    return NULL;
}

/* reads and parses a file; on error logs "<name>: line N: ..." and returns NULL */
static JNode *jparse_file(const char *path, const char *name) {
    FILE *f = fopen(path, "rb");
    long size;
    char *buf;
    JParser j;
    JNode *root;
    if (!f) { logf_("%s not found", name); return NULL; }
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (char *)malloc((size_t)size + 1);
    if (!buf || fread(buf, 1, (size_t)size, f) != (size_t)size) { fclose(f); free(buf); logf_("%s: cannot read", name); return NULL; }
    fclose(f);
    buf[size] = 0;
    j.p = buf;
    if (!memcmp(buf, "\xEF\xBB\xBF", 3)) j.p += 3;      /* UTF-8 BOM */
    j.err = NULL;
    j.line = 1;
    root = jvalue(&j);
    if (root) {
        jskip(&j);
        if (*j.p) { j.err = "text after the end"; jfree(root); root = NULL; }
    }
    if (!root) logf_("%s: invalid JSON in line %d: %s - file skipped", name, j.line, j.err ? j.err : "?");
    else if (root->type != J_OBJ) { logf_("%s: must be a JSON object { ... } - file skipped", name); jfree(root); root = NULL; }
    free(buf);
    return root;
}

static JNode *jget(JNode *obj, const char *key) {
    JNode *c;
    if (!obj || obj->type != J_OBJ) return NULL;
    for (c = obj->child; c; c = c->next)
        if (!strcmp(c->key, key)) return c;
    return NULL;
}

static const char *jstr(JNode *obj, const char *key) {
    JNode *n = jget(obj, key);
    return n && n->type == J_STR ? n->str : NULL;
}

/* number, or a string with a whole number (e.g. "$print:SLOTS" after the mod manager replaced it) */
static int jlong(JNode *n, long *out) {
    char *end;
    if (!n) return 0;
    if (n->type == J_NUM) { *out = (long)n->num; return n->num == (double)*out; }
    if (n->type != J_STR || !n->str[0]) return 0;
    {   /* decimal, or hexadecimal with 0x (no octal: "010" is 10) */
        const char *q = n->str + (n->str[0] == '-' || n->str[0] == '+');
        *out = strtol(n->str, &end, (q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) ? 16 : 10);
    }
    return *end == 0;
}

/* ------------------------------------------------------------- catalog */
#define FORMAT_VERSION 1        /* highest "format" of catalog and mod files this DLL understands */
static const char *g_features[] = { "values", "catalog", "occurrence", "builds", NULL };                       /* what a mod file may "require" */
static const char *g_known[] = { "$schema", "format", "require", "description", "values", "catalog", NULL };
static const char *g_reserved[] = { "hooks", "tclCommands", "calls", NULL }; /* planned sections */

enum { K_INT32, K_INT8, K_CSTRING };
typedef struct {
    char dir[128];
    char glob[4][64];
    int nglob;
} Check;                 /* "check": { "tgaPixels": ... }: all matching TGAs need width*height == value */

typedef struct {
    char id[64];
    int kind;
    long expect;
    char expect_s[128];
    char anchor[256];
    int xref;            /* -1 = last, otherwise index */
    int from, to;
    Pattern pat[4];
    int npat;
    int occurrence;      /* 0 = patterns must match exactly once, n = take the n-th match */
    int haslocate;       /* has a signature ("locate") */
    struct { char exe[20]; DWORD rva; } build[8];   /* fixed addresses per exe ("builds"), fallback */
    int nbuild;
    const char *via;     /* how the address was found, for the log */
    Check check[2];
    int ncheck;
    int badcheck;        /* catalog asks for a check this DLL does not know -> never applied */
    BYTE *target;        /* resolved address of the value */
    const char *error;
    /* requested by mod files */
    char value[256];
    char defined[64];    /* catalog.json or the mod file that defined the entry */
    char source[64];     /* mod file that set the value */
    int conflict;
    int dupof;           /* index+1 of the entry with the same id that a mod defined first, 0 = none */
} Entry;

#define MAX_ENTRIES 128
static Entry g_cat[MAX_ENTRIES];
static int g_ncat;

static int in_list(const char **list, const char *s) {
    for (; *list; list++) if (!strcmp(*list, s)) return 1;
    return 0;
}

/* folder of the exe (= game folder) + name */
static void game_path(const char *name, char *out, size_t size) {
    char *slash;
    GetModuleFileNameA(NULL, out, (DWORD)size);
    slash = strrchr(out, '\\');
    if (slash) slash[1] = 0; else out[0] = 0;
    strncat(out, name, size - strlen(out) - 1);
}

static Entry *find_entry(const char *id) {
    int i;
    for (i = 0; i < g_ncat; i++)
        if (!g_cat[i].dupof && !strcmp(g_cat[i].id, id)) return &g_cat[i];
    return NULL;
}

/* one catalog entry, from catalog.json "values" or a mod file's "catalog"; src = file name for the log */
static void catalog_entry(JNode *v, int idx, const char *src) {
    Entry *e;
    JNode *loc, *n, *p, *chk;
    const char *id = jstr(v, "id"), *type = jstr(v, "type"), *anchor;
    if (!id || !type) { logf_("%s: catalog entry %d needs \"id\" and \"type\"", src, idx); return; }
    if ((e = find_entry(id)) != NULL && !strcmp(e->defined, "catalog.json")) {
        logf_("%s: %s is already defined in catalog.json - own definition ignored", src, id);
        return;
    }
    /* defined by another mod before: kept as a second definition, both must locate the same address */
    if (g_ncat >= MAX_ENTRIES) { logf_("%s: too many catalog entries", src); return; }
    {
        Entry *first = e;
        e = &g_cat[g_ncat];
        memset(e, 0, sizeof *e);
        if (first) e->dupof = (int)(first - g_cat) + 1;
    }
    if (strlen(id) >= sizeof e->id) { logf_("%s: id %.40s... is longer than 63 characters - skipped", src, id); return; }
    strncpy(e->id, id, sizeof e->id - 1);
    strncpy(e->defined, src, sizeof e->defined - 1);
    if (!strcmp(type, "int32")) e->kind = K_INT32;
    else if (!strcmp(type, "int8")) e->kind = K_INT8;
    else if (!strcmp(type, "cstring")) e->kind = K_CSTRING;
    else { logf_("%s: %s: unknown type %s", src, id, type); return; }
    n = jget(v, "vanilla");
    if (e->kind == K_CSTRING) {
        if (!n || n->type != J_STR) { logf_("%s: %s: \"vanilla\" must be a string", src, id); return; }
        strncpy(e->expect_s, n->str, sizeof e->expect_s - 1);
    } else if (!jlong(n, &e->expect)) { logf_("%s: %s: \"vanilla\" must be a number", src, id); return; }
    loc = jget(v, "locate");
    n = jget(v, "builds");
    if (!loc && !n) { logf_("%s: %s: needs \"locate\" and/or \"builds\"", src, id); return; }
    if (n) {                     /* "builds": { "<TimeDateStamp>_<EntryPoint>": { "rva": "0x..." } } */
        if (n->type != J_OBJ) { logf_("%s: %s: \"builds\" must be an object", src, id); return; }
        for (p = n->child; p && e->nbuild < 8; p = p->next) {
            long rva;
            if (!jlong(jget(p, "rva"), &rva) || rva <= 0 || strlen(p->key) >= sizeof e->build[0].exe) {
                logf_("%s: %s: builds \"%s\" needs \"rva\"", src, id, p->key);
                return;
            }
            strcpy(e->build[e->nbuild].exe, p->key);
            e->build[e->nbuild++].rva = (DWORD)rva;
        }
    }
    if (!loc) goto located;
    e->haslocate = 1;
    anchor = jstr(loc, "anchor");
    if (!anchor) { logf_("%s: %s: \"locate\" needs \"anchor\"", src, id); return; }
    if (strlen(anchor) >= sizeof e->anchor) { logf_("%s: %s: anchor longer than 255 characters", src, id); return; }
    strncpy(e->anchor, anchor, sizeof e->anchor - 1);
    if (e->kind != K_CSTRING) {
        long x;
        n = jget(loc, "xref");
        if (!n || (n->type == J_STR && !strcmp(n->str, "last"))) e->xref = -1;
        else if (n->type == J_STR && !strcmp(n->str, "first")) e->xref = 0;
        else if (jlong(n, &x)) e->xref = (int)x;
        else { logf_("%s: %s: bad \"xref\"", src, id); return; }
        n = jget(loc, "window");
        if (!n || n->type != J_ARR || !n->child || !n->child->next ||
            n->child->type != J_NUM || n->child->next->type != J_NUM) { logf_("%s: %s: \"window\" must be [from, to]", src, id); return; }
        e->from = (int)n->child->num;
        e->to = (int)n->child->next->num;
        n = jget(loc, "patterns");
        for (p = n && n->type == J_ARR ? n->child : NULL; p && e->npat < 4; p = p->next) {
            const char *bytes = jstr(p, "bytes");
            long at;
            if (!bytes || !jlong(jget(p, "at"), &at) || !compile_pattern(bytes, &e->pat[e->npat])) {
                logf_("%s: %s: bad pattern (needs \"bytes\" and \"at\")", src, id);
                return;
            }
            e->pat[e->npat++].at = (int)at;
        }
        if (!e->npat) { logf_("%s: %s: no \"patterns\"", src, id); return; }
        n = jget(loc, "occurrence");
        if (n) {
            long occ;
            if (!jlong(n, &occ) || occ < 1) { logf_("%s: %s: \"occurrence\" must be 1 or more", src, id); return; }
            e->occurrence = (int)occ;
        }
    }
located:
    chk = jget(v, "check");
    for (n = chk && chk->type == J_OBJ ? chk->child : NULL; n; n = n->next) {
        if (!strcmp(n->key, "tgaPixels") && e->ncheck < 2) {
            Check *c = &e->check[e->ncheck++];
            const char *dir = jstr(n, "dir");
            JNode *files = jget(n, "files");
            strncpy(c->dir, dir ? dir : "", sizeof c->dir - 1);
            for (p = files && files->type == J_ARR ? files->child : NULL; p && c->nglob < 4; p = p->next)
                if (p->type == J_STR) strncpy(c->glob[c->nglob++], p->str, sizeof c->glob[0] - 1);
            if (!dir || !c->nglob) { logf_("%s: %s: tgaPixels needs \"dir\" and \"files\"", src, id); e->badcheck = 1; }
        } else {
            logf_("%s: %s: unknown check '%s' - this value will not be applied", src, id, n->key);
            e->badcheck = 1;
        }
    }
    g_ncat++;
}

static void load_catalog(const char *path) {
    JNode *root = jparse_file(path, "EnginePatch\\catalog.json"), *n, *v;
    long format = 0;
    int i = 0;
    if (!root) return;
    if (!jlong(jget(root, "format"), &format) || format > FORMAT_VERSION)
        logf_("catalog format %ld is not supported by this DLL (%d) - unknown parts are skipped", format, FORMAT_VERSION);
    n = jget(root, "values");
    for (v = n && n->type == J_ARR ? n->child : NULL; v; v = v->next, i++) catalog_entry(v, i, "catalog.json");
    for (n = root->child; n; n = n->next)
        if (in_list(g_reserved, n->key)) logf_("catalog: \"%s\" is planned for a later version - ignored", n->key);
    jfree(root);
}

/* --------------------------------------------------------------- locate */
static void resolve_sig(Entry *e) {
    BYTE *strs[4], *refs[64], *ref, *p, *hit = NULL;
    int ns, nr, i, hits = 0;
    ns = find_string(e->anchor, strs, 4);
    if (ns != 1) { e->error = ns ? "anchor string not unique" : "anchor string not found"; return; }
    if (e->kind == K_CSTRING) {
        if (strcmp((char *)strs[0], e->expect_s)) { e->error = "unexpected string"; return; }
        e->target = strs[0];
        return;
    }
    nr = find_xrefs(strs[0], refs, 64);
    if (nr == 0) { e->error = "no code reference to anchor"; return; }
    if (nr > 64) nr = 64;
    ref = e->xref < 0 ? refs[nr - 1] : (e->xref < nr ? refs[e->xref] : NULL);
    if (!ref) { e->error = "reference index out of range"; return; }
    /* without "occurrence" the patterns must match exactly once in the window, otherwise take the n-th match */
    for (p = ref + 4 + e->from; p < ref + 4 + e->to; p++)
        for (i = 0; i < e->npat; i++)
            if (match_at(p, &e->pat[i])) {
                hits++;
                if (hits == (e->occurrence ? e->occurrence : 1)) hit = p + e->pat[i].at;
            }
    if (!hits) { e->error = "pattern not found"; return; }
    if (!e->occurrence && hits != 1) { e->error = "pattern ambiguous (several matches, set \"occurrence\")"; return; }
    if (!hit) { e->error = "fewer matches than \"occurrence\""; return; }
    if (e->kind == K_INT32 && *(long *)hit != e->expect) { e->error = "unexpected value (other version or already patched?)"; return; }
    if (e->kind == K_INT8 && *(signed char *)hit != (signed char)e->expect) { e->error = "unexpected value"; return; }
    e->target = hit;
}

/* signature first; if it fails (or there is none), the fixed address for this exe from "builds" */
static void resolve(Entry *e) {
    int i;
    if (e->haslocate) {
        resolve_sig(e);
        if (e->target) { e->via = "signature"; return; }
    }
    for (i = 0; i < e->nbuild; i++) {
        BYTE *a;
        size_t need = e->kind == K_INT32 ? 4 : e->kind == K_INT8 ? 1 : strlen(e->expect_s) + 1;
        if (_stricmp(e->build[i].exe, g_exeid)) continue;
        if (e->build[i].rva + need > g_imgsize) { e->error = "builds: rva outside the exe"; return; }
        a = g_base + e->build[i].rva;
        if ((e->kind == K_INT32 && *(long *)a != e->expect) ||
            (e->kind == K_INT8 && *(signed char *)a != (signed char)e->expect) ||
            (e->kind == K_CSTRING && strcmp((char *)a, e->expect_s))) {
            e->error = "builds: unexpected value at this address";
            return;
        }
        e->target = a;
        e->error = NULL;
        e->via = "builds";
        return;
    }
    if (!e->haslocate) e->error = "no address for this exe in \"builds\"";
}

/* ---------------------------------------------------------------- checks */
/* case-insensitive wildcard match (* and ?) on the long file name. FindFirstFile alone is not enough: it also
   matches the 8.3 short name, so "*.tga" finds "gnd_a01.tga_copy" (short name GND_A0~1.TGA), e.g. the
   backups the mod manager keeps next to replaced files. */
static int wild_match(const char *p, const char *s) {
    if (!*p) return !*s;
    if (*p == '*') return wild_match(p + 1, s) || (*s && wild_match(p, s + 1));
    if (!*s) return 0;
    if (*p != '?' && tolower((unsigned char)*p) != tolower((unsigned char)*s)) return 0;
    return wild_match(p + 1, s + 1);
}

/* every TGA matching dir\glob must have width*height == want; returns 1 if ok */
static int check_tga_pixels(const Check *c, long want) {
    char pattern[MAX_PATH], rel[256], file[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int g, found = 0, bad = 0;
    for (g = 0; g < c->nglob; g++) {
        snprintf(rel, sizeof rel, "%s\\%s", c->dir, c->glob[g]);
        game_path(rel, pattern, sizeof pattern);
        h = FindFirstFileA(pattern, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            unsigned char hdr[18];
            FILE *f;
            long px;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (!wild_match(c->glob[g], fd.cFileName)) continue;
            snprintf(rel, sizeof rel, "%s\\%s", c->dir, fd.cFileName);
            game_path(rel, file, sizeof file);
            f = fopen(file, "rb");
            if (!f) continue;
            if (fread(hdr, 1, 18, f) == 18) {
                px = (long)(hdr[12] | hdr[13] << 8) * (long)(hdr[14] | hdr[15] << 8);
                found++;
                if (px != want) {
                    if (bad < 5) logf_("    %s: %ux%u = %ld pixels, expected %ld", rel,
                                       hdr[12] | hdr[13] << 8, hdr[14] | hdr[15] << 8, px, want);
                    bad++;
                }
            }
            fclose(f);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    if (!found) { logf_("    no file matches %s\\%s", c->dir, c->glob[0]); return 0; }
    if (bad) { logf_("    %d of %d textures in %s have the wrong size", bad, found, c->dir); return 0; }
    logf_("    %d textures in %s checked", found, c->dir);
    return 1;
}

/* ----------------------------------------------------------------- apply */
static int write_mem(BYTE *dst, const void *src, size_t n) {
    DWORD old;
    if (!VirtualProtect(dst, n, PAGE_EXECUTE_READWRITE, &old)) return 0;
    memcpy(dst, src, n);
    VirtualProtect(dst, n, old, &old);
    FlushInstructionCache(GetCurrentProcess(), dst, n);
    return 1;
}

static void apply(Entry *e) {
    char buf[256];
    const char *value = e->value;
    int i;
    if (e->kind != K_CSTRING) {
        long v = strtol(value, NULL, 0);
        for (i = 0; i < e->ncheck; i++)
            if (!check_tga_pixels(&e->check[i], v)) {
                logf_("  %-28s check failed - not applied (the game would crash)", e->id);
                return;
            }
    }
    if (e->kind == K_INT32) {
        long v = strtol(value, NULL, 0);
        if (write_mem(e->target, &v, 4)) logf_("  %-28s %ld -> %ld at %p (%s)", e->id, e->expect, v, e->target, e->source);
    } else if (e->kind == K_INT8) {
        long v = strtol(value, NULL, 0);
        signed char b = (signed char)v;
        if (v < -128 || v > 127) { logf_("  %-28s value %ld does not fit into one byte", e->id, v); return; }
        if (write_mem(e->target, &b, 1)) logf_("  %-28s %ld -> %ld at %p (%s)", e->id, e->expect, v, e->target, e->source);
    } else {
        size_t room = strlen(e->expect_s), n = strlen(value);
        while (e->target[room] == 0 && e->target[room + 1] == 0) room++;  /* padding zeros */
        if (n > room) { logf_("  %-28s '%s' too long (%u bytes free)", e->id, value, (unsigned)room); return; }
        memset(buf, 0, sizeof buf);
        memcpy(buf, value, n);
        if (write_mem(e->target, buf, strlen(e->expect_s) > n ? strlen(e->expect_s) + 1 : n + 1))
            logf_("  %-28s '%s' -> '%s' at %p (%s)", e->id, e->expect_s, value, e->target, e->source);
    }
}

/* ------------------------------------------------------------ mod files */
/* one "values" member: "<id>": <number or string> */
static void mod_value(JNode *v, const char *name) {
    Entry *e = find_entry(v->key);
    char value[256];
    long num;
    if (!e) { logf_("%s: unknown value %s - skipped", name, v->key); return; }
    if (e->kind == K_CSTRING) {
        if (v->type != J_STR) { logf_("%s: %s must be a string", name, v->key); return; }
        strncpy(value, v->str, sizeof value - 1);
        value[sizeof value - 1] = 0;
    } else {
        if (!jlong(v, &num)) { logf_("%s: %s must be a whole number", name, v->key); return; }
        snprintf(value, sizeof value, "%ld", num);
    }
    if (e->source[0] && strcmp(e->value, value)) {
        logf_("%s: %s = %s conflicts with %s from %s", name, v->key, value, e->value, e->source);
        e->conflict = 1;
        return;
    }
    strcpy(e->value, value);
    strncpy(e->source, name, sizeof e->source - 1);
}

/* parses and validates a mod file; returns NULL if it has to be skipped */
static JNode *open_mod_file(const char *path, const char *name) {
    JNode *root = jparse_file(path, name), *n, *v;
    long format;
    if (!root) return NULL;
    if (!jlong(jget(root, "format"), &format)) {
        logf_("%s: needs \"format\": 1 - file skipped", name);
        goto skip;
    }
    if (format > FORMAT_VERSION) {
        logf_("%s: format %ld needs a newer EnginePatch (this one: %d) - file skipped", name, format, FORMAT_VERSION);
        goto skip;
    }
    n = jget(root, "require");
    for (v = n && n->type == J_ARR ? n->child : NULL; v; v = v->next)
        if (v->type != J_STR || !in_list(g_features, v->str)) {
            logf_("%s: requires \"%s\", which this EnginePatch does not support - file skipped",
                  name, v->type == J_STR ? v->str : "?");
            goto skip;
        }
    for (n = root->child; n; n = n->next) {
        if (in_list(g_reserved, n->key))
            logf_("%s: \"%s\" is planned for a later version - ignored (add it to \"require\" to skip the whole file instead)", name, n->key);
        else if (!in_list(g_known, n->key))
            logf_("%s: unknown section \"%s\" - ignored", name, n->key);
    }
    return root;
skip:
    jfree(root);
    return NULL;
}

/* all EnginePatch\mods\*.json in name order:
   pass 1 adds the "catalog" entries of all mods, pass 2 reads the "values" (so a mod may use an entry of another mod) */
static int load_mod_files(void) {
    char pattern[MAX_PATH], path[MAX_PATH], rel[MAX_PATH];
    static char names[64][64];
    JNode *roots[64];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int n = 0, i, j, k;
    game_path("EnginePatch\\mods\\*.json", pattern, sizeof pattern);
    h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (n >= 64 || strlen(fd.cFileName) >= 64) { logf_("mod file %s skipped (max. 64 files, names below 64 characters)", fd.cFileName); continue; }
        strcpy(names[n++], fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    for (i = 1; i < n; i++)                      /* insertion sort, case-insensitive */
        for (j = i; j > 0 && _stricmp(names[j - 1], names[j]) > 0; j--) {
            char tmp[64];
            strcpy(tmp, names[j]); strcpy(names[j], names[j - 1]); strcpy(names[j - 1], tmp);
        }
    for (i = 0; i < n; i++) {
        JNode *c, *v;
        snprintf(rel, sizeof rel, "EnginePatch\\mods\\%s", names[i]);
        game_path(rel, path, sizeof path);
        logf_("mod file %s", names[i]);
        roots[i] = open_mod_file(path, names[i]);
        c = jget(roots[i], "catalog");
        if (c && c->type != J_ARR) logf_("%s: \"catalog\" must be a list [ { entry }, ... ]", names[i]);
        else for (v = c ? c->child : NULL, k = 0; v; v = v->next, k++) catalog_entry(v, k, names[i]);
    }
    for (i = 0; i < n; i++) {
        JNode *vals = jget(roots[i], "values"), *v;
        if (vals && vals->type != J_OBJ) logf_("%s: \"values\" must be an object { \"id\": value, ... }", names[i]);
        else for (v = vals ? vals->child : NULL; v; v = v->next) mod_value(v, names[i]);
        jfree(roots[i]);
    }
    return n;
}

static void run_patches(void) {
    char path[MAX_PATH];
    int i, any = 0;
    game_path("enginepatch.log", path, sizeof path);
    g_log = fopen(path, "w");
    logf_("EnginePatch %s (format %d)", ENGINEPATCH_VERSION, FORMAT_VERSION);
    if (!image_init()) { logf_("cannot read exe image"); return; }
    game_path("EnginePatch\\catalog.json", path, sizeof path);
    load_catalog(path);
    logf_("exe %s, base %p, %d sections, %d catalog values", g_exeid, g_base, g_nsec, g_ncat);
    if (!load_mod_files()) { logf_("no EnginePatch\\mods\\*.json - nothing to do"); return; }
    for (i = 0; i < g_ncat; i++) if (g_cat[i].source[0]) any = 1;
    if (!any) { logf_("no values requested - nothing to do"); return; }
    /* locate everything first: a patch may change another entry's anchor string */
    for (i = 0; i < g_ncat; i++)
        if (g_cat[i].source[0] && !g_cat[i].conflict) resolve(&g_cat[i]);
    /* the same id defined by several mods: all definitions must find the same address */
    for (i = 0; i < g_ncat; i++) {
        Entry *d = &g_cat[i], *o;
        if (!d->dupof) continue;
        o = &g_cat[d->dupof - 1];
        if (!o->source[0]) continue;
        resolve(d);
        if (d->kind != o->kind || !d->target || d->target != o->target) {
            logf_("%s is defined differently in %s and %s - not applied", o->id, o->defined, d->defined);
            o->conflict = 1;
        }
    }
    /* two ids that locate the same address (e.g. a mod's own entry and a catalog entry) must agree */
    for (i = 0; i < g_ncat; i++) {
        int k;
        Entry *a = &g_cat[i];
        if (!a->target || !a->source[0]) continue;
        for (k = i + 1; k < g_ncat; k++) {
            Entry *b = &g_cat[k];
            if (b->target == a->target && b->source[0] && strcmp(a->value, b->value)) {
                logf_("%s (%s) and %s (%s) change the same address differently", a->id, a->source, b->id, b->source);
                a->conflict = b->conflict = 1;
            }
        }
    }
    for (i = 0; i < g_ncat; i++)
        if (g_cat[i].target && g_cat[i].via && !strcmp(g_cat[i].via, "builds") && !g_cat[i].dupof)
            logf_("  %-28s found via \"builds\" (fixed address for this exe)", g_cat[i].id);
    logf_("applying:");
    for (i = 0; i < g_ncat; i++) {
        Entry *e = &g_cat[i];
        if (!e->source[0]) continue;
        if (e->conflict) { logf_("  %-28s mods disagree - not applied", e->id); continue; }
        if (e->badcheck) { logf_("  %-28s catalog check not supported - not applied", e->id); continue; }
        if (!e->target) { logf_("  %-28s not found in this exe (%s) - skipped", e->id, e->error); continue; }
        apply(e);
    }
    logf_("done");
}

/* ------------------------------------------------------- dsound forwarding */
static HMODULE g_real;
static FARPROC real_proc(const char *name) {
    if (!g_real) {
        char path[MAX_PATH];
        GetSystemDirectoryA(path, MAX_PATH);   /* SysWOW64 for this 32-bit process */
        strncat(path, "\\dsound.dll", MAX_PATH - strlen(path) - 1);
        g_real = LoadLibraryA(path);
        if (!g_real) return NULL;
    }
    return GetProcAddress(g_real, name);
}

#define E_FAIL_ ((HRESULT)0x80004005L)
#define FWD(name, params, args, types) \
    typedef HRESULT (WINAPI *name##_t) types; \
    HRESULT WINAPI proxy_##name params { \
        name##_t f = (name##_t)real_proc(#name); \
        return f ? f args : E_FAIL_; \
    }

FWD(DirectSoundCreate, (void *a, void *b, void *c), (a, b, c), (void *, void *, void *))
FWD(DirectSoundCreate8, (void *a, void *b, void *c), (a, b, c), (void *, void *, void *))
FWD(DirectSoundCaptureCreate, (void *a, void *b, void *c), (a, b, c), (void *, void *, void *))
FWD(DirectSoundCaptureCreate8, (void *a, void *b, void *c), (a, b, c), (void *, void *, void *))
FWD(DirectSoundEnumerateA, (void *a, void *b), (a, b), (void *, void *))
FWD(DirectSoundEnumerateW, (void *a, void *b), (a, b), (void *, void *))
FWD(DirectSoundCaptureEnumerateA, (void *a, void *b), (a, b), (void *, void *))
FWD(DirectSoundCaptureEnumerateW, (void *a, void *b), (a, b), (void *, void *))
FWD(GetDeviceID, (void *a, void *b), (a, b), (void *, void *))
FWD(DllGetClassObject, (void *a, void *b, void *c), (a, b, c), (void *, void *, void *))
FWD(DllCanUnloadNow, (void), (), (void))
FWD(DirectSoundFullDuplexCreate,
    (void *a, void *b, void *c, void *d, void *e, DWORD f_, void *g, void *h, void *i, void *j),
    (a, b, c, d, e, f_, g, h, i, j),
    (void *, void *, void *, void *, void *, DWORD, void *, void *, void *, void *))

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(inst);
        run_patches();   /* the exe is mapped and relocated, its code has not run yet */
    } else if (reason == DLL_PROCESS_DETACH && g_log) {
        fclose(g_log);
    }
    return TRUE;
}
