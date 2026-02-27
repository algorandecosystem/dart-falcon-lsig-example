/*
 * falcon_wrapper.c
 *
 * Heap-based shims for the three main FALCON_DET1024 operations so that
 * Dart FFI callers do not overflow the thread stack with the large C-side
 * temporary buffers (up to ~78 KB for signing).
 */

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#include "deterministic.h"
#include "falcon.h"

/* Compile-time sizes for logn=10 (Falcon-1024) */
#define TMPKG_SIZE   ((28u << 10) + (3u << 10) + 7)   /* FALCON_TMPSIZE_KEYGEN(10)   ~31 KB */
#define TMPSD_SIZE   ((78u << 10) + 7)                  /* FALCON_TMPSIZE_SIGNDYN(10)  ~78 KB */
#define TMPVV_SIZE   ((8u  << 10) + 1)                  /* FALCON_TMPSIZE_VERIFY(10)   ~8 KB  */
/* salted sig buffer: FALCON_SIG_COMPRESSED_MAXSIZE(10) = 1462 bytes */
#define SALTED_SIG_MAXSIZE (((((11u << 10) + 101u) + 7u) >> 3) + 41)

/* Forward-declare non-header helpers that live in deterministic.c */
void falcon_det1024_write_salt(uint8_t dst[40], uint8_t salt_version);
void falcon_det1024_resalt(uint8_t *salted_sig,
    const uint8_t *unsalted_sig, size_t unsalted_sig_len);

/*
 * Generate a FALCON_DET1024 keypair using the OS entropy source.
 * Uses heap-allocated tmp to avoid a ~31 KB stack allocation.
 *
 * privkey must be FALCON_DET1024_PRIVKEY_SIZE bytes.
 * pubkey  must be FALCON_DET1024_PUBKEY_SIZE  bytes.
 *
 * Returns 0 on success, negative on error.
 */
int falcon_det1024_keygen_random(void *privkey, void *pubkey)
{
    shake256_context rng;
    int rc = shake256_init_prng_from_system(&rng);
    if (rc != 0) return rc;

    void *tmp = malloc(TMPKG_SIZE);
    if (tmp == NULL) return FALCON_ERR_INTERNAL;

    rc = falcon_keygen_make(&rng, FALCON_DET1024_LOGN,
        privkey, FALCON_DET1024_PRIVKEY_SIZE,
        pubkey,  FALCON_DET1024_PUBKEY_SIZE,
        tmp, TMPKG_SIZE);
    free(tmp);
    return rc;
}

/*
 * Sign data with FALCON_DET1024 (compressed format), heap-based tmp.
 * Equivalent to falcon_det1024_sign_compressed but avoids the ~78 KB
 * stack allocation that would overflow a Dart FFI thread's stack.
 *
 * sig     output buffer, must be >= FALCON_DET1024_SIG_COMPRESSED_MAXSIZE bytes.
 * sig_len in/out: set to buf size on entry, actual sig length on success.
 * privkey FALCON_DET1024_PRIVKEY_SIZE bytes.
 * data    message bytes.
 *
 * Returns 0 on success, negative on error.
 */
int falcon_det1024_sign_heap(void *sig, size_t *sig_len,
    const void *privkey, const void *data, size_t data_len)
{
    if (falcon_get_logn(privkey, FALCON_DET1024_PRIVKEY_SIZE) != FALCON_DET1024_LOGN)
        return FALCON_ERR_FORMAT;

    void *tmpsd = malloc(TMPSD_SIZE);
    if (tmpsd == NULL) return FALCON_ERR_INTERNAL;

    uint8_t *saltedsig = (uint8_t *)malloc(SALTED_SIG_MAXSIZE);
    if (saltedsig == NULL) { free(tmpsd); return FALCON_ERR_INTERNAL; }

    shake256_context detrng;
    shake256_context hd;
    uint8_t logn_buf[1] = {FALCON_DET1024_LOGN};
    uint8_t salt[40];
    size_t saltedsig_len = SALTED_SIG_MAXSIZE;

    /* Deterministic RNG: SHAKE256(logn || privkey || data) */
    shake256_init(&detrng);
    shake256_inject(&detrng, logn_buf, 1);
    shake256_inject(&detrng, privkey, FALCON_DET1024_PRIVKEY_SIZE);
    shake256_inject(&detrng, data, data_len);
    shake256_flip(&detrng);

    falcon_det1024_write_salt(salt, FALCON_DET1024_CURRENT_SALT_VERSION);

    /* Hash: SHAKE256(salt || data) */
    shake256_init(&hd);
    shake256_inject(&hd, salt, 40);
    shake256_inject(&hd, data, data_len);

    int r = falcon_sign_dyn_finish(&detrng, saltedsig, &saltedsig_len,
        FALCON_SIG_COMPRESSED, privkey, FALCON_DET1024_PRIVKEY_SIZE,
        &hd, salt, tmpsd, TMPSD_SIZE);

    if (r == 0) {
        uint8_t *sigbytes = (uint8_t *)sig;
        sigbytes[0] = saltedsig[0] | 0x80;   /* set MSB → det1024 header */
        sigbytes[1] = FALCON_DET1024_CURRENT_SALT_VERSION;
        memcpy(sigbytes + 2, saltedsig + 41, saltedsig_len - 41);
        *sig_len = saltedsig_len - 40 + 1;    /* strip 40-byte salt, add 1-byte version */
    }

    free(saltedsig);
    free(tmpsd);
    return r;
}

/*
 * Verify a FALCON_DET1024 compressed signature, heap-based tmp.
 * Equivalent to falcon_det1024_verify_compressed but avoids stack allocs.
 *
 * Returns 0 if signature is valid, negative on error or invalid sig.
 */
int falcon_det1024_verify_heap(const void *sig, size_t sig_len,
    const void *pubkey, const void *data, size_t data_len)
{
    if (sig_len < 2) return FALCON_ERR_BADSIG;
    if (((const uint8_t *)sig)[0] != FALCON_DET1024_SIG_COMPRESSED_HEADER)
        return FALCON_ERR_BADSIG;

    size_t salted_sig_len = sig_len + 40 - 1;
    if (salted_sig_len > SALTED_SIG_MAXSIZE) return FALCON_ERR_BADSIG;

    void *tmpvv = malloc(TMPVV_SIZE);
    if (tmpvv == NULL) return FALCON_ERR_INTERNAL;

    uint8_t *salted_sig = (uint8_t *)malloc(SALTED_SIG_MAXSIZE);
    if (salted_sig == NULL) { free(tmpvv); return FALCON_ERR_INTERNAL; }

    falcon_det1024_resalt(salted_sig, (const uint8_t *)sig, sig_len);

    int r = falcon_verify(salted_sig, salted_sig_len, FALCON_SIG_COMPRESSED,
        pubkey, FALCON_DET1024_PUBKEY_SIZE, data, data_len,
        tmpvv, TMPVV_SIZE);

    free(salted_sig);
    free(tmpvv);
    return r;
}
