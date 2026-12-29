// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file page_test.c
/// @brief Tests of ngx_cp_decider_page. With --show, the page in English goes to stdout.
///
/// Pages and texts lie in memory of exactly their size, so that a sanitizer sees an access outside of them.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../ngx_cp_decider_page.h"

#define COUNT(list) (sizeof(list) / sizeof((list)[0]))
#define ID "7c1e5b0a-3f42-4d19-9a6e-b2c8d0f41e77"
#define NOW 1798386059 // 2026-12-27 15:40:59 UTC

static const char *test_name = "";

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            printf("FAILED %s, line %d: %s\n", test_name, __LINE__, #condition); \
            fflush(stdout); \
            _Exit(1); \
        } \
    } while (0)

typedef struct {
    unsigned char *bytes;
    size_t length;
} Page;

/// A copy in memory of exactly its size.
static unsigned char *
copy(const char *text, size_t length)
{
    unsigned char *memory = malloc(length > 0 ? length : 1);

    CHECK(memory != NULL);
    memcpy(memory, text, length);
    return memory;
}

/// Makes a page, checks its length, and that nothing is written if the memory is too small.
static Page
make(int german, const char *title, size_t title_len, const char *body, size_t body_len)
{
    unsigned char *own_title = copy(title, title_len);
    unsigned char *own_body = copy(body, body_len);
    unsigned char *id = copy(ID, strlen(ID));
    DeciderPage what = { german, own_title, own_body, title_len, body_len, id, strlen(ID), NOW };
    Page page;
    unsigned char *small;
    size_t i;

    page.length = ngx_cp_decider_page(NULL, 0, &what);
    CHECK(page.length > 0);
    page.bytes = malloc(page.length);
    small = malloc(page.length - 1);
    CHECK(page.bytes != NULL && small != NULL);
    memset(page.bytes, 0xFF, page.length);
    memset(small, 0xFF, page.length - 1);
    CHECK(ngx_cp_decider_page(page.bytes, page.length, &what) == page.length);
    CHECK(memchr(page.bytes, 0xFF, page.length) == NULL);
    CHECK(ngx_cp_decider_page(small, page.length - 1, &what) == page.length);
    for (i = 0; i + 1 < page.length; i++) CHECK(small[i] == 0xFF);
    free(small);
    free(id);
    free(own_body);
    free(own_title);
    return page;
}

static int
times(const Page *page, const char *text)
{
    const unsigned char *from = page->bytes;
    const unsigned char *found;
    int count = 0;

    while ((found = memmem(from, page->length - (size_t)(from - page->bytes), text, strlen(text))) != NULL) {
        count++;
        from = found + 1;
    }
    return count;
}

static void
the_page_has_its_parts(void)
{
    static const char *const never[] = {
        "http", "<script", "<img", "url(", "@import", "OAS", "oas-", "WAF", "openappsec", "open-appsec", "Check Point",
        "nginx", "{title}", "{text}", "{lang}", "{reference}", "{id}", "{time}", "{now}", "{home}"
    };
    Page english = make(0, "", 0, "", 0);
    Page german = make(1, "", 0, "", 0);
    size_t i;

    CHECK(memcmp(english.bytes, "<!doctype html>\n<html lang=\"en\"><head>", 38) == 0);
    CHECK(memcmp(german.bytes, "<!doctype html>\n<html lang=\"de\"><head>", 38) == 0);
    CHECK(memcmp(english.bytes + english.length - 14, "</body></html>", 14) == 0);
    CHECK(times(&english, "<title>This request was blocked</title>") == 1);
    CHECK(times(&english, "<h1>This request was blocked</h1><p>The protection of this website took your request for an "
        "attack. If you did nothing unusual, send the reference number to the owner of the website.</p>") == 1);
    CHECK(times(&english, "<dt>Reference number</dt><dd>" ID "</dd><dt>Time</dt><dd>2026-12-27 15:40 UTC</dd>") == 1);
    CHECK(times(&english, "<a href=\"/\">Go to the start page</a>") == 1);
    CHECK(times(&german, "<title>Diese Anfrage wurde gesperrt</title>") == 1);
    CHECK(times(&german, "<h1>Diese Anfrage wurde gesperrt</h1><p>Der Schutz dieser Website hat deine Anfrage für einen "
        "Angriff gehalten. Hast du nichts Ungewöhnliches getan, schick die Referenznummer an den Betreiber der "
        "Website.</p>") == 1);
    CHECK(times(&german, "<dt>Referenznummer</dt><dd>" ID "</dd><dt>Zeit</dt><dd>2026-12-27 15:40 UTC</dd>") == 1);
    CHECK(times(&german, "<a href=\"/\">Zur Startseite</a>") == 1);
    CHECK(times(&english, "<meta charset=\"utf-8\">") == 1);
    CHECK(times(&english, "<meta name=\"robots\" content=\"noindex\">") == 1);
    // The mark is part of the page, so that nothing has to be loaded
    CHECK(times(&english, "<main><svg viewBox=\"0 0 64 64\" aria-hidden=\"true\">") == 1);
    CHECK(times(&english, "class=\"bar\"") == 0);
    CHECK(times(&english, "@media(prefers-color-scheme:dark){:root{--bg:#12263a") == 1);
    CHECK(english.length < 4096 && german.length < 4096);
    for (i = 0; i < COUNT(never); i++) CHECK(times(&english, never[i]) == 0 && times(&german, never[i]) == 0);
    free(english.bytes);
    free(german.bytes);
}

static void
own_texts_go_before_the_ones_of_the_language(void)
{
    Page page = make(1, "Own title", 9, "", 0);

    CHECK(times(&page, "Own title") == 2);
    CHECK(times(&page, "Diese Anfrage wurde gesperrt") == 0);
    CHECK(times(&page, "Der Schutz dieser Website") == 1);
    free(page.bytes);
    page = make(0, "", 0, "Line 1\nLine 2", 13);
    CHECK(times(&page, "<h1>This request was blocked</h1><p>Line 1\nLine 2</p>") == 1);
    CHECK(times(&page, "The protection") == 0);
    free(page.bytes);
}

/// The text between <p> and </p>.
static void
expect_text(const char *text, size_t length, const char *expected)
{
    char wanted[256];
    Page page = make(0, "", 0, text, length);

    snprintf(wanted, sizeof(wanted), "<p>%s</p>", expected);
    CHECK(times(&page, wanted) == 1);
    free(page.bytes);
}

#define EXPECT(text, expected) expect_text(text, sizeof(text) - 1, expected)
#define BAD "\xEF\xBF\xBD"

static void
bytes_with_a_meaning_are_masked(void)
{
    Page page = make(0, "<b>\"&'", 6, "", 0);

    CHECK(times(&page, "<title>&lt;b&gt;&quot;&amp;&#39;</title>") == 1);
    CHECK(times(&page, "<h1>&lt;b&gt;&quot;&amp;&#39;</h1>") == 1);
    free(page.bytes);
    EXPECT("{id} {title}", "{id} {title}"); // a text is not a template
    EXPECT("a\nb", "a\nb");
    EXPECT("a\rb\tc\0d\x7F", "a" BAD "b" BAD "c" BAD "d" BAD);
    EXPECT("\xC2\xA0 \xDF\xBF \xE0\xA0\x80 \xED\x9F\xBF \xEE\x80\x80 \xF0\x90\x80\x80 \xF4\x8F\xBF\xBF",
        "\xC2\xA0 \xDF\xBF \xE0\xA0\x80 \xED\x9F\xBF \xEE\x80\x80 \xF0\x90\x80\x80 \xF4\x8F\xBF\xBF");
    EXPECT("\x80" "a", BAD "a");
    EXPECT("\xC0\xAF", BAD BAD); // a form that is too long
    EXPECT("\xE0\x9F\xBF", BAD BAD BAD);
    EXPECT("\xED\xA0\x80", BAD BAD BAD); // half of a pair of UTF-16
    EXPECT("\xF0\x8F\xBF\xBF", BAD BAD BAD BAD);
    EXPECT("\xF4\x90\x80\x80", BAD BAD BAD BAD);
    EXPECT("\xF5" "a", BAD "a");
    EXPECT("a\xE2\x82", "a" BAD BAD); // ends in the middle
    EXPECT("\xE2\x82<", BAD BAD "&lt;");
}

static void
the_language_with_the_higher_quality_counts(void)
{
    static const struct { const char *value; int german; } cases[] = {
        { "", 0 }, { "de", 1 }, { "en", 0 }, { "DE", 1 }, { "de-CH", 1 }, { "de-CH,de;q=0.9,en;q=0.8", 1 },
        { "en-US,en;q=0.9,de;q=0.8", 0 }, { "en;q=0.5, de;q=0.501", 1 }, { "de;q=0.5,en;q=0.5", 1 },
        { "en;q=0.5,de;q=0.5", 0 }, { "fr", 0 }, { "fr, de;q=0.1", 1 }, { "de;q=0", 0 }, { "de;q=0.000, fr", 0 },
        { "de;q=0,en;q=0", 0 }, { "den", 0 }, { "d", 0 }, { "*", 0 }, { "de;q=1.000,en", 1 }, { "en;q=0.1 , de ; q=0.2", 1 },
        { "de;q=2", 0 }, { "de;q=1.001", 0 }, { "de;q=", 0 }, { "de;q=0.1234", 0 }, { "de;level=1", 0 }, { ",,;,de", 1 },
        { "de_CH", 0 }, { "de\t;Q=0.3", 1 }, { "de;q=0.1,de;q=0.9,en;q=0.5", 1 }, { "de;q=.5", 0 },
    };
    size_t i;

    for (i = 0; i < COUNT(cases); i++) {
        unsigned char *value = copy(cases[i].value, strlen(cases[i].value));
        DeciderLanguage language = { 0, 0 };

        ngx_cp_decider_language(value, strlen(cases[i].value), &language);
        if (language.german != cases[i].german) printf("%s gives %d\n", cases[i].value, language.german);
        CHECK(language.german == cases[i].german);
        free(value);
    }
}

static void
more_than_one_header_counts_as_one(void)
{
    DeciderLanguage language = { 0, 0 };

    ngx_cp_decider_language((const unsigned char *)"en;q=0.4", 8, &language);
    ngx_cp_decider_language((const unsigned char *)"de;q=0.6", 8, &language);
    CHECK(language.german == 1);
    ngx_cp_decider_language((const unsigned char *)"en;q=0.6", 8, &language);
    CHECK(language.german == 1);
    ngx_cp_decider_language((const unsigned char *)"en;q=0.7", 8, &language);
    CHECK(language.german == 0);
}

#define TEST(name) { #name, name }

static const struct { const char *name; void (*run)(void); } tests[] = {
    TEST(the_page_has_its_parts),
    TEST(own_texts_go_before_the_ones_of_the_language),
    TEST(bytes_with_a_meaning_are_masked),
    TEST(the_language_with_the_higher_quality_counts),
    TEST(more_than_one_header_counts_as_one),
};

int
main(int argc, char **argv)
{
    size_t i;

    if (argc > 1 && strcmp(argv[1], "--show") == 0) {
        Page page = make(0, "", 0, "", 0);

        fwrite(page.bytes, 1, page.length, stdout);
        free(page.bytes);
        return 0;
    }
    for (i = 0; i < COUNT(tests); i++) {
        test_name = tests[i].name;
        tests[i].run();
        printf("passed %s\n", test_name);
        fflush(stdout);
    }
    return 0;
}
