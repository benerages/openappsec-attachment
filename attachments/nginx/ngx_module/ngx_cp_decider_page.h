// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file ngx_cp_decider_page.h
/// @brief The page that a client gets when oas-agent has blocked its request.
///
/// Nothing here depends on nginx. There is no global variable, no output and no system call.
#ifndef __NGX_CP_DECIDER_PAGE_H__
#define __NGX_CP_DECIDER_PAGE_H__

#include <stddef.h>
#include <time.h>

/// The language that a client prefers. All zero is English, for a client that names none of the two.
typedef struct {
    int german;
    int quality; ///< In thousandths. 0 if neither de nor en was named.
} DeciderLanguage;

/// What the page shows. A text with the length 0 is replaced by the one of the language.
typedef struct {
    int german;
    const unsigned char *title, *body;
    size_t title_len, body_len;
    const unsigned char *id;
    size_t id_len;
    time_t now;
} DeciderPage;

///
/// @brief Reads the value of a header Accept-Language. With more than one of them, call it for each, in their order.
/// @param[in] value The value.
/// @param[in] length The length of the value.
/// @param[in, out] language What was found up to now.
///
void
ngx_cp_decider_language(const unsigned char *value, size_t length, DeciderLanguage *language);

///
/// @brief Makes the page.
/// @param[out] out Memory for the page, or NULL.
/// @param[in] size The size of out. If the page is longer, nothing is written.
/// @param[in] page What the page shows. The texts can have any bytes.
/// @returns The length of the page.
///
size_t
ngx_cp_decider_page(unsigned char *out, size_t size, const DeciderPage *page);

#endif // __NGX_CP_DECIDER_PAGE_H__
