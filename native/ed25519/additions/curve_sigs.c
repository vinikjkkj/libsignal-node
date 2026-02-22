#include <string.h>
#include <stdlib.h>
#include "ge.h"
#include "curve_sigs.h"
#include "crypto_sign.h"

int curve25519_sign(unsigned char* signature_out,
                    const unsigned char* curve25519_privkey,
                    const unsigned char* msg, size_t msg_len)
{
  ge_p3 ed_pubkey_point; /* Ed25519 pubkey point */
  unsigned char ed_keypair[64]; /* privkey followed by pubkey */
  const unsigned char empty_msg = 0;
  unsigned char* sigbuf = NULL; /* working buffer */
  unsigned long long sigbuf_out_len = 0;
  unsigned char sign_bit = 0;

  if (!signature_out || !curve25519_privkey || (!msg && msg_len > 0)) {
    return -2;
  }

  if (msg_len > ((size_t)-1) - 64) {
    return -2;
  }

  if (!msg) {
    msg = &empty_msg;
  }

  sigbuf = (unsigned char*)malloc(msg_len + 64);
  if (!sigbuf) {
    return -2;
  }

  /* Convert the Curve25519 privkey to an Ed25519 keypair */
  memmove(ed_keypair, curve25519_privkey, 32);
  ge_scalarmult_base(&ed_pubkey_point, curve25519_privkey);
  ge_p3_tobytes(ed_keypair + 32, &ed_pubkey_point);
  sign_bit = ed_keypair[63] & 0x80;

  /* Perform an Ed25519 signature with explicit private key */
  if (crypto_sign_modified(sigbuf, &sigbuf_out_len, msg, msg_len, ed_keypair) != 0) {
    memset(ed_keypair, 0, sizeof(ed_keypair));
    free(sigbuf);
    return -2;
  }
  memmove(signature_out, sigbuf, 64);

  /* Encode the sign bit into signature (in unused high bit of S) */
  signature_out[63] &= 0x7F; /* bit should be zero already, but just in case */
  signature_out[63] |= sign_bit;
  
  memset(ed_keypair, 0, sizeof(ed_keypair));
  free(sigbuf);
  return 0;
}

int curve25519_verify(const unsigned char* signature,
                      const unsigned char* curve25519_pubkey,
                      const unsigned char* msg, size_t msg_len)
{
  fe mont_x, mont_x_minus_one, mont_x_plus_one, inv_mont_x_plus_one;
  fe one;
  fe ed_y;
  unsigned char ed_pubkey[32];
  unsigned char sig_copy[64];
  const unsigned char empty_msg = 0;
  unsigned long long some_retval;
  unsigned char* verifybuf = NULL;
  unsigned char* verifybuf2 = NULL;
  int retval;

  if (!signature || !curve25519_pubkey || (!msg && msg_len > 0)) {
    return -2;
  }

  if (msg_len > ((size_t)-1) - 64) {
    return -2;
  }

  if (!msg) {
    msg = &empty_msg;
  }

  memmove(sig_copy, signature, 64);

  /* Convert the Curve25519 public key into an Ed25519 public key.  In
     particular, convert Curve25519's "montgomery" x-coordinate into an
     Ed25519 "edwards" y-coordinate:

     ed_y = (mont_x - 1) / (mont_x + 1)

     NOTE: mont_x=-1 is converted to ed_y=0 since fe_invert is mod-exp
  */
  fe_frombytes(mont_x, curve25519_pubkey);
  fe_1(one);
  fe_sub(mont_x_minus_one, mont_x, one);
  fe_add(mont_x_plus_one, mont_x, one);
  fe_invert(inv_mont_x_plus_one, mont_x_plus_one);
  fe_mul(ed_y, mont_x_minus_one, inv_mont_x_plus_one);
  fe_tobytes(ed_pubkey, ed_y);

  /* Copy the sign bit, and remove it from signature */
  ed_pubkey[31] &= 0x7F;  /* bit should be zero already, but just in case */
  ed_pubkey[31] |= (sig_copy[63] & 0x80);
  sig_copy[63] &= 0x7F;

  /* Allocate buffers for verification */
  verifybuf = (unsigned char*)malloc(msg_len + 64);
  verifybuf2 = (unsigned char*)malloc(msg_len + 64);
  if (!verifybuf || !verifybuf2) {
    free(verifybuf);
    free(verifybuf2);
    return -2;
  }

  memmove(verifybuf, sig_copy, 64);
  if (msg_len > 0) {
    memmove(verifybuf + 64, msg, msg_len);
  }

  /* Perform an Ed25519 verification */
  retval = crypto_sign_open(verifybuf2, &some_retval, verifybuf, 64 + msg_len, ed_pubkey);

  free(verifybuf);
  free(verifybuf2);
  
  return retval;
}
