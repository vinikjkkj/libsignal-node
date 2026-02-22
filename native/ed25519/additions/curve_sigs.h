
#ifndef __CURVE_SIGS_H__
#define __CURVE_SIGS_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* returns 0 on success, -2 on internal failure */
int curve25519_sign(unsigned char* signature_out,
                    const unsigned char* curve25519_privkey,
                    const unsigned char* msg, size_t msg_len);

/* returns 0 on success, -1 on invalid signature, -2 on internal failure */
int curve25519_verify(const unsigned char* signature,
                      const unsigned char* curve25519_pubkey,
                      const unsigned char* msg, size_t msg_len);

/* helper function - modified version of crypto_sign() to use 
   explicit private key */
int crypto_sign_modified(
  unsigned char *sm,unsigned long long *smlen,
  const unsigned char *m,unsigned long long mlen,
  const unsigned char *sk
  );

#ifdef __cplusplus
}
#endif

#endif
