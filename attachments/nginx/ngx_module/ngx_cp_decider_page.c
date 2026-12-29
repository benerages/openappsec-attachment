// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_page.c
#define _POSIX_C_SOURCE 200809L
#include "ngx_cp_decider_page.h"

#include <string.h>

#define MAX_QUALITY 1000
#define REPLACEMENT "\xEF\xBF\xBD" // U+FFFD
#define TIME_BYTES 32

/// Each name in braces is replaced, see find_name. All other braces belong to the style.
static const char template[] =
    "<!doctype html>\n"
    "<html lang=\"{lang}\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    "<meta name=\"robots\" content=\"noindex\"><title>{title}</title><style>\n"
    ":root{color-scheme:light dark;--bg:#fff;--fg:#12263a;--a:#0a6b6e;--b:#d9962a}\n"
    "@media(prefers-color-scheme:dark){:root{--bg:#12263a;--fg:#eaf3f3;--a:#6fd0c8;--b:#f0b94d}}\n"
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-content:center;padding:30px 24px;"
    "background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}\n"
    "main{max-width:34rem}svg{display:block;width:48px;height:48px;margin-bottom:20px;fill:var(--a)}circle{fill:var(--b)}\n"
    "h1{font-size:23px;line-height:1.25;margin:0 0 10px;overflow-wrap:anywhere}"
    "p{margin:0 0 18px;white-space:pre-line;overflow-wrap:anywhere}\n"
    "dl{margin:0 0 18px;font-size:14px}dd{margin:0 0 8px;font-weight:600;overflow-wrap:anywhere}"
    "a{color:var(--a);text-underline-offset:3px}\n"
    "</style></head><body><main><svg viewBox=\"0 0 64 64\" aria-hidden=\"true\">"
    "<path d=\"M6 58V32a26 26 0 0 1 52 0v26H44V33a12 12 0 0 0-24 0v25Z\"/><circle cx=\"32\" cy=\"50\" r=\"6\"/></svg>"
    "<h1>{title}</h1><p>{text}</p>"
    "<dl><dt>{reference}</dt><dd>{id}</dd><dt>{time}</dt><dd>{now}</dd></dl><a href=\"/\">{home}</a></main></body></html>";

typedef enum { LANG, TITLE, TEXT, REFERENCE, ID, TIME, NOW, HOME, NAMES } Name;

static const char *const names[NAMES] = {
    "{lang}", "{title}", "{text}", "{reference}", "{id}", "{time}", "{now}", "{home}"
};

static const char *const texts[2][NAMES] = {
    {
        [LANG] = "en",
        [TITLE] = "This request was blocked",
        [TEXT] = "The protection of this website took your request for an attack. If you did nothing unusual, send the "
            "reference number to the owner of the website.",
        [REFERENCE] = "Reference number",
        [TIME] = "Time",
        [HOME] = "Go to the start page",
    },
    {
        [LANG] = "de",
        [TITLE] = "Diese Anfrage wurde gesperrt",
        [TEXT] = "Der Schutz dieser Website hat deine Anfrage für einen Angriff gehalten. Hast du nichts Ungewöhnliches "
            "getan, schick die Referenznummer an den Betreiber der Website.",
        [REFERENCE] = "Referenznummer",
        [TIME] = "Zeit",
        [HOME] = "Zur Startseite",
    },
};

/// Counts the bytes, and writes them if there is memory.
typedef struct {
    unsigned char *next; ///< NULL if the page is only counted.
    size_t length;
} Output;

static void
put(Output *output, const void *bytes, size_t length)
{
    if (output->next != NULL) {
        memcpy(output->next, bytes, length);
        output->next += length;
    }
    output->length += length;
}

/// Gives the length of the character of UTF-8 at the start of the text, or 0 if there is none.
static size_t
utf8_length(const unsigned char *text, size_t length)
{
    unsigned char first = text[0];
    unsigned char low = 0x80;
    unsigned char high = 0xBF;
    size_t bytes;
    size_t i;

    if (first < 0x80) return 1;
    if (first < 0xC2 || first > 0xF4) return 0;
    bytes = first < 0xE0 ? 2 : first < 0xF0 ? 3 : 4;
    if (length < bytes) return 0;

    // The second byte excludes forms that are too long, halves of pairs of UTF-16 and what is above U+10FFFF
    if (first == 0xE0) low = 0xA0;
    if (first == 0xED) high = 0x9F;
    if (first == 0xF0) low = 0x90;
    if (first == 0xF4) high = 0x8F;
    if (text[1] < low || text[1] > high) return 0;
    for (i = 2; i < bytes; i++) {
        if (text[i] < 0x80 || text[i] > 0xBF) return 0;
    }
    return bytes;
}

/// Writes a text of the policy, so that it is only text on the page.
static void
put_masked(Output *output, const unsigned char *text, size_t length)
{
    size_t bytes;

    for (; length > 0; text += bytes, length -= bytes) {
        bytes = utf8_length(text, length);
        if (bytes == 0 || (*text < 0x20 && *text != '\n') || *text == 0x7F) {
            put(output, REPLACEMENT, 3);
            bytes = 1;
            continue;
        }
        switch (*text) {
            case '&': put(output, "&amp;", 5); break;
            case '<': put(output, "&lt;", 4); break;
            case '>': put(output, "&gt;", 4); break;
            case '"': put(output, "&quot;", 6); break;
            case '\'': put(output, "&#39;", 5); break;
            default: put(output, text, bytes);
        }
    }
}

/// Finds the name that the template has here. NAMES if there is none.
static Name
find_name(const char *at)
{
    Name name = LANG;

    while (name < NAMES && strncmp(at, names[name], strlen(names[name])) != 0) name++;
    return name;
}

static void
put_name(Output *output, Name name, const DeciderPage *page)
{
    const char *text = texts[page->german != 0][name];
    char now[TIME_BYTES];
    struct tm utc;

    if (name == ID) {
        put_masked(output, page->id, page->id_len);
    } else if (name == NOW) {
        if (gmtime_r(&page->now, &utc) != NULL) {
            put(output, now, strftime(now, sizeof(now), "%Y-%m-%d %H:%M UTC", &utc));
        }
    } else if (name == TITLE && page->title_len > 0) {
        put_masked(output, page->title, page->title_len);
    } else if (name == TEXT && page->body_len > 0) {
        put_masked(output, page->body, page->body_len);
    } else {
        put(output, text, strlen(text));
    }
}

static size_t
write_page(unsigned char *out, const DeciderPage *page)
{
    Output output = { out, 0 };
    const char *at = template;
    const char *brace;
    Name name;

    while ((brace = strchr(at, '{')) != NULL) {
        put(&output, at, (size_t)(brace - at));
        name = find_name(brace);
        if (name == NAMES) {
            put(&output, brace, 1);
            at = brace + 1;
        } else {
            put_name(&output, name, page);
            at = brace + strlen(names[name]);
        }
    }
    put(&output, at, strlen(at));
    return output.length;
}

size_t
ngx_cp_decider_page(unsigned char *out, size_t size, const DeciderPage *page)
{
    size_t length = write_page(NULL, page);

    if (out != NULL && length <= size) write_page(out, page);
    return length;
}

static int
is_space(unsigned char c)
{
    return c == ' ' || c == '\t';
}

/// Reads "0", "1" or a number between them with at most three digits after the point, in thousandths. -1 if it is none.
static int
read_quality(const unsigned char *text, size_t length)
{
    int quality;
    int unit = 100;
    size_t i;

    if (length == 0 || (text[0] != '0' && text[0] != '1')) return -1;
    quality = (text[0] - '0') * MAX_QUALITY;
    if (length == 1) return quality;
    if (text[1] != '.' || length > 5) return -1;
    for (i = 2; i < length; i++, unit /= 10) {
        if (text[i] < '0' || text[i] > '9') return -1;
        quality += (text[i] - '0') * unit;
    }
    return quality <= MAX_QUALITY ? quality : -1;
}

/// Reads one element of the list, such as " de-CH ; q=0.9".
static void
read_element(const unsigned char *text, size_t length, DeciderLanguage *language)
{
    int quality = MAX_QUALITY;
    int german;
    size_t tag;

    while (length > 0 && is_space(text[0])) text++, length--;
    while (length > 0 && is_space(text[length - 1])) length--;
    if (length < 2) return;

    // Lower case, for letters
    german = (text[0] | 0x20) == 'd' && (text[1] | 0x20) == 'e';
    if (!german && ((text[0] | 0x20) != 'e' || (text[1] | 0x20) != 'n')) return;

    for (tag = 2; tag < length && text[tag] != ';' && !is_space(text[tag]); tag++) continue;
    if (tag > 2 && text[2] != '-') return;
    text += tag;
    length -= tag;
    if (length > 0) {
        while (length > 0 && (is_space(text[0]) || text[0] == ';')) text++, length--;
        if (length < 2 || (text[0] | 0x20) != 'q' || text[1] != '=') return;
        quality = read_quality(text + 2, length - 2);
    }

    if (quality > language->quality) {
        language->quality = quality;
        language->german = german;
    }
}

void
ngx_cp_decider_language(const unsigned char *value, size_t length, DeciderLanguage *language)
{
    size_t end;

    while (length > 0) {
        for (end = 0; end < length && value[end] != ','; end++) continue;
        read_element(value, end, language);
        if (end == length) return;
        value += end + 1;
        length -= end + 1;
    }
}
