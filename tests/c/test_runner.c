/*
 * Runs pure C unit tests that don't need a running server (see tests/py/
 * for the HTTP-level integration tests). Each test function uses assert()
 * and aborts on the first failure, which is enough for `make test_c` to
 * fail loudly and point at the exact check that broke.
 */
#include <stdbool.h>
#include <stdio.h>

#include "tests.h"

/* The trace macros ask settings.c, which isn't linked here. */
int tc_log_level(void)
{
    return 0;
}

bool tc_log_color(void)
{
    return false;
}

typedef struct
{
    const char *name;
    void (*fn)(void);
} test_case_t;

static const test_case_t tests[] = {
    {"os_spawnvp", test_os_spawnvp},
    {"os_shell_quote", test_os_shell_quote},
    {"os_chmod_owner_only", test_os_chmod_owner_only},
    {"fs_remove_filename", test_fs_remove_filename},
    {"fs_replace_file", test_fs_replace_file},
    {"hex_encode", test_hex_encode},
    {"escape_string", test_escape_string},
    {"split_url", test_split_url},
    {"ipv4_is_public", test_ipv4_is_public},
    {"esp32_port_patch", test_esp32_port_patch},
    {"esp32_port_patch_check", test_esp32_port_patch_check},
    {"socket_receive_line_from_full_buffer", test_socket_receive_line_from_full_buffer},
    {"socket_receive_line_capped_at_size", test_socket_receive_line_capped_at_size},
    {"box_cert_id", test_box_cert_id},
    {"box_cert_issuer_known", test_box_cert_issuer_known},
    {"zip_write_stored", test_zip_write_stored},
    {"error_text", test_error_text},
    {"log_lock", test_log_lock},
    {"range_ext", test_range_ext},
    {"os_task_ends_without_its_stack", test_os_task_ends_without_its_stack},
    {"os_task_has_a_big_stack", test_os_task_has_a_big_stack},
    {"mpi_prime", test_mpi_prime},
};

int main(void)
{
    size_t count = sizeof(tests) / sizeof(tests[0]);

    for (size_t i = 0; i < count; i++)
    {
        printf("[ RUN  ] %s\n", tests[i].name);
        tests[i].fn();
        printf("[  OK  ] %s\n", tests[i].name);
    }

    printf("%zu C test(s) passed\n", count);
    return 0;
}
