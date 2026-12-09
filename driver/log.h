/* log.h - slog2 + stderr logging for devc-vcrypto. SPDX-License-Identifier: Apache-2.0 */
#ifndef LOG_H_INCLUDED
#define LOG_H_INCLUDED

#include <stdio.h>
#include <sys/slog2.h>

extern slog2_buffer_t g_slog;
extern int g_verbose;

#define log_info(fmt, ...) do { \
        if (g_slog) slog2f(g_slog, 0, SLOG2_INFO, fmt, ##__VA_ARGS__); \
        if (g_verbose) fprintf(stderr, "devc-vcrypto: " fmt "\n", ##__VA_ARGS__); } while (0)
#define log_err(fmt, ...) do { \
        if (g_slog) slog2f(g_slog, 0, SLOG2_ERROR, fmt, ##__VA_ARGS__); \
        fprintf(stderr, "devc-vcrypto: error: " fmt "\n", ##__VA_ARGS__); } while (0)

#endif
