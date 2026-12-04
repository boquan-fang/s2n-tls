/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License").
 * You may not use this file except in compliance with the License.
 * A copy of the License is located at
 *
 *  http://aws.amazon.com/apache2.0
 *
 * or in the "license" file accompanying this file. This file is distributed
 * on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 * express or implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

#include "s2n_test.h"
#include "testlib/s2n_testlib.h"
#include "tls/s2n_config.h"
#include "tls/s2n_connection.h"
#include "tls/s2n_kem.h"
#include "tls/s2n_security_policies.h"
#include "tls/s2n_tls13.h"

#define S2N_TEST_MAX_SESSION_SIZE 5000

/* A single-entry cache, standing in for the application's cache */
struct s2n_test_cache {
    uint8_t session[S2N_TEST_MAX_SESSION_SIZE];
    size_t session_len;
    uint16_t kx_hint;

    uint32_t take_session_calls;
    uint32_t set_kx_hint_calls;
    uint32_t store_kx_hint_calls;
    uint32_t session_ticket_calls;
};

static int s2n_test_session_ticket_cb(struct s2n_connection *conn, void *ctx, struct s2n_session_ticket *ticket)
{
    struct s2n_test_cache *cache = (struct s2n_test_cache *) ctx;
    POSIX_ENSURE_REF(cache);
    cache->session_ticket_calls++;

    size_t len = 0;
    POSIX_GUARD(s2n_session_ticket_get_data_len(ticket, &len));
    POSIX_ENSURE_LTE(len, sizeof(cache->session));
    POSIX_GUARD(s2n_session_ticket_get_data(ticket, sizeof(cache->session), cache->session));
    cache->session_len = len;
    return S2N_SUCCESS;
}

static int s2n_test_take_session_cb(struct s2n_connection *conn, void *ctx)
{
    struct s2n_test_cache *cache = (struct s2n_test_cache *) ctx;
    POSIX_ENSURE_REF(cache);
    cache->take_session_calls++;

    if (cache->session_len > 0) {
        POSIX_GUARD(s2n_connection_set_session(conn, cache->session, cache->session_len));
        /* Tickets are single-use */
        cache->session_len = 0;
    }
    return S2N_SUCCESS;
}

static int s2n_test_set_kx_hint_cb(struct s2n_connection *conn, void *ctx)
{
    struct s2n_test_cache *cache = (struct s2n_test_cache *) ctx;
    POSIX_ENSURE_REF(cache);
    cache->set_kx_hint_calls++;

    if (cache->kx_hint != 0) {
        POSIX_GUARD(s2n_connection_set_kx_hint(conn, cache->kx_hint));
    }
    return S2N_SUCCESS;
}

static int s2n_test_store_kx_hint_cb(struct s2n_connection *conn, void *ctx, uint16_t kx_hint)
{
    struct s2n_test_cache *cache = (struct s2n_test_cache *) ctx;
    POSIX_ENSURE_REF(cache);
    cache->store_kx_hint_calls++;
    cache->kx_hint = kx_hint;
    return S2N_SUCCESS;
}

struct s2n_test_handshake_result {
    bool hello_retry;
    bool resumed;
};

/* Runs a handshake, then exchanges application data so that the client
 * receives the server's NewSessionTicket.
 */
static S2N_RESULT s2n_test_handshake(struct s2n_config *client_config, struct s2n_config *server_config,
        const struct s2n_security_policy *client_policy, const struct s2n_security_policy *server_policy,
        struct s2n_test_handshake_result *result)
{
    DEFER_CLEANUP(struct s2n_connection *client = s2n_connection_new(S2N_CLIENT), s2n_connection_ptr_free);
    RESULT_ENSURE_REF(client);
    RESULT_GUARD_POSIX(s2n_connection_set_config(client, client_config));
    RESULT_GUARD_POSIX(s2n_set_server_name(client, "localhost"));
    client->security_policy_override = client_policy;

    DEFER_CLEANUP(struct s2n_connection *server = s2n_connection_new(S2N_SERVER), s2n_connection_ptr_free);
    RESULT_ENSURE_REF(server);
    RESULT_GUARD_POSIX(s2n_connection_set_config(server, server_config));
    server->security_policy_override = server_policy;

    DEFER_CLEANUP(struct s2n_test_io_stuffer_pair io_pair = { 0 }, s2n_io_stuffer_pair_free);
    RESULT_GUARD(s2n_io_stuffer_pair_init(&io_pair));
    RESULT_GUARD(s2n_connections_set_io_stuffer_pair(client, server, &io_pair));

    RESULT_GUARD_POSIX(s2n_negotiate_test_server_and_client(server, client));
    RESULT_GUARD(s2n_send_and_recv_test(server, client));

    result->hello_retry = s2n_is_hello_retry_handshake(client);
    result->resumed = s2n_connection_is_session_resumed(client);
    return S2N_RESULT_OK;
}

struct s2n_test_case {
    const char *name;
    const struct s2n_security_policy *client_policy;
    const struct s2n_security_policy *server_policy;
    bool disable_x509_verification;
    /* Whether the first handshake, with an empty cache, needs a HelloRetryRequest */
    bool expect_hello_retry;
    /* The kx hint the first handshake stores, or 0 if it stores none */
    uint16_t expected_kx_hint;
};

int main(int argc, char **argv)
{
    BEGIN_TEST();

    if (!s2n_is_tls13_fully_supported()) {
        END_TEST();
    }

    /* The client prefers secp256r1 but also supports secp384r1 */
    const struct s2n_ecc_named_curve *const client_curves[] = {
        &s2n_ecc_curve_secp256r1,
        &s2n_ecc_curve_secp384r1,
    };
    const struct s2n_ecc_preferences client_ecc_pref = {
        .count = s2n_array_len(client_curves),
        .ecc_curves = client_curves,
    };
    struct s2n_security_policy client_policy = security_policy_test_all_tls13;
    client_policy.ecc_preferences = &client_ecc_pref;

    /* The PQ client also supports KEM groups, and prefers the first available one */
    const struct s2n_kem_group *client_kem_groups[] = {
        &s2n_x25519_mlkem_768,
        &s2n_secp256r1_mlkem_768,
        &s2n_secp384r1_mlkem_1024,
    };
    const struct s2n_kem_preferences client_kem_pref = {
        .tls13_kem_group_count = s2n_array_len(client_kem_groups),
        .tls13_kem_groups = client_kem_groups,
    };
    struct s2n_security_policy client_pq_policy = client_policy;
    client_pq_policy.kem_preferences = &client_kem_pref;

    /* This server only supports secp384r1, which is not the client's default */
    const struct s2n_ecc_named_curve *const server_curves[] = {
        &s2n_ecc_curve_secp384r1,
    };
    const struct s2n_ecc_preferences server_ecc_pref = {
        .count = s2n_array_len(server_curves),
        .ecc_curves = server_curves,
    };
    struct s2n_security_policy server_policy = security_policy_test_all_tls13;
    server_policy.ecc_preferences = &server_ecc_pref;

    /* This server also supports secp384r1_mlkem_1024, which is not the client's default */
    const struct s2n_kem_group *server_kem_groups[] = {
        &s2n_secp384r1_mlkem_1024,
    };
    const struct s2n_kem_preferences server_kem_pref = {
        .tls13_kem_group_count = s2n_array_len(server_kem_groups),
        .tls13_kem_groups = server_kem_groups,
    };
    struct s2n_security_policy server_pq_policy = server_policy;
    server_pq_policy.kem_preferences = &server_kem_pref;

    DEFER_CLEANUP(struct s2n_cert_chain_and_key *chain_and_key = NULL, s2n_cert_chain_and_key_ptr_free);
    EXPECT_SUCCESS(s2n_test_cert_chain_and_key_new(&chain_and_key,
            S2N_DEFAULT_TEST_CERT_CHAIN, S2N_DEFAULT_TEST_PRIVATE_KEY));

    DEFER_CLEANUP(struct s2n_config *server_config = s2n_config_new_minimal(), s2n_config_ptr_free);
    EXPECT_NOT_NULL(server_config);
    EXPECT_SUCCESS(s2n_config_add_cert_chain_and_key_to_store(server_config, chain_and_key));
    EXPECT_OK(s2n_resumption_test_ticket_key_setup(server_config));

    const struct s2n_test_case test_cases[] = {
        {
                .name = "server accepts the default key share",
                .client_policy = &client_policy,
                .server_policy = &client_policy,
                .expect_hello_retry = false,
                .expected_kx_hint = TLS_EC_CURVE_SECP_256_R1,
        },
        {
                .name = "server requests a curve",
                .client_policy = &client_policy,
                .server_policy = &server_policy,
                .expect_hello_retry = true,
                .expected_kx_hint = TLS_EC_CURVE_SECP_384_R1,
        },
        {
                .name = "server requests a KEM group",
                .client_policy = &client_pq_policy,
                .server_policy = &server_pq_policy,
                .expect_hello_retry = true,
                .expected_kx_hint = s2n_secp384r1_mlkem_1024.iana_id,
        },
        {
                .name = "server is not authenticated",
                .client_policy = &client_policy,
                .server_policy = &server_policy,
                .disable_x509_verification = true,
                .expect_hello_retry = true,
                .expected_kx_hint = 0,
        },
    };

    for (size_t i = 0; i < s2n_array_len(test_cases); i++) {
        const struct s2n_test_case *test_case = &test_cases[i];

        if (test_case->client_policy == &client_pq_policy && !s2n_kem_group_is_available(&s2n_secp384r1_mlkem_1024)) {
            continue;
        }

        struct s2n_test_cache cache = { 0 };
        DEFER_CLEANUP(struct s2n_config *client_config = s2n_config_new_minimal(), s2n_config_ptr_free);
        EXPECT_NOT_NULL(client_config);
        if (test_case->disable_x509_verification) {
            EXPECT_SUCCESS(s2n_config_disable_x509_verification(client_config));
        } else {
            EXPECT_SUCCESS(s2n_config_set_verification_ca_location(client_config, S2N_DEFAULT_TEST_CERT_CHAIN, NULL));
        }
        EXPECT_SUCCESS(s2n_config_set_session_tickets_onoff(client_config, 1));
        EXPECT_SUCCESS(s2n_config_set_session_ticket_cb(client_config, s2n_test_session_ticket_cb, &cache));
        EXPECT_SUCCESS(s2n_config_set_take_session_cb(client_config, s2n_test_take_session_cb, &cache));
        EXPECT_SUCCESS(s2n_config_set_set_kx_hint_cb(client_config, s2n_test_set_kx_hint_cb, &cache));
        EXPECT_SUCCESS(s2n_config_set_store_kx_hint_cb(client_config, s2n_test_store_kx_hint_cb, &cache));

        /* First handshake: the cache is empty, so this is a full handshake.
         * The client stores the session ticket and the kx hint.
         */
        struct s2n_test_handshake_result result = { 0 };
        EXPECT_OK(s2n_test_handshake(client_config, server_config,
                test_case->client_policy, test_case->server_policy, &result));
        EXPECT_EQUAL(result.hello_retry, test_case->expect_hello_retry);
        EXPECT_FALSE(result.resumed);

        /* The ClientHello sent after a HelloRetryRequest doesn't call the callbacks again */
        EXPECT_EQUAL(cache.take_session_calls, 1);
        EXPECT_EQUAL(cache.set_kx_hint_calls, 1);

        EXPECT_EQUAL(cache.session_ticket_calls, 1);
        EXPECT_TRUE(cache.session_len > 0);
        EXPECT_EQUAL(cache.store_kx_hint_calls, test_case->expected_kx_hint ? 1 : 0);
        EXPECT_EQUAL(cache.kx_hint, test_case->expected_kx_hint);

        /* Second handshake: the client resumes with the session ticket.
         * If it has a kx hint, it sends the key share the server wants, so no retry is needed.
         */
        EXPECT_OK(s2n_test_handshake(client_config, server_config,
                test_case->client_policy, test_case->server_policy, &result));
        EXPECT_TRUE(result.resumed);
        if (test_case->expected_kx_hint) {
            EXPECT_FALSE(result.hello_retry);
        } else {
            EXPECT_EQUAL(result.hello_retry, test_case->expect_hello_retry);
        }

        EXPECT_EQUAL(cache.take_session_calls, 2);
        EXPECT_EQUAL(cache.set_kx_hint_calls, 2);

        /* The client stores the new session ticket, and refreshes the kx hint */
        EXPECT_EQUAL(cache.session_ticket_calls, 2);
        EXPECT_TRUE(cache.session_len > 0);
        EXPECT_EQUAL(cache.store_kx_hint_calls, test_case->expected_kx_hint ? 2 : 0);
        EXPECT_EQUAL(cache.kx_hint, test_case->expected_kx_hint);
    }

    END_TEST();
}
