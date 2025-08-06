#include "kernel/bip39.cl"
#include "kernel/common.cl"
#include "kernel/ec.cl"
#include "kernel/sha256.cl"
include "kernel/sha512.cl"

void to_base58(const uchar *data, int len, char *out) {
  const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  uchar buffer[34] = {0};
  int j = 33;
  int start_at = 34 - len;
  for (int i = 0; i < len; i++) {
    buffer[start_at + i] = data[i];
  }

  int size = 34;
  while (size > 0 && buffer[size - 1] == 0) {
    size--;
  }

  int out_len = 0;
  for (int i = 0; i < size; i++) {
    int carry = buffer[i];
    int k = 0;
    while (k < out_len || carry > 0) {
      carry += 256 * (k < out_len ? out[k] : 0);
      out[k] = carry % 58;
      carry /= 58;
      k++;
    }
    out_len = k;
  }

  for (int i = 0; i < len && data[i] == 0; i++) {
    out[out_len++] = 0;
  }

  for (int i = 0, j = out_len - 1; i < j; i++, j--) {
    char temp = out[i];
    out[i] = out[j];
    out[j] = temp;
  }

  for (int i = 0; i < out_len; i++) {
    out[i] = alphabet[out[i]];
  }
  out[out_len] = 0;
}

__kernel void verify(__global uint *mnemonicWords, __global ulong *H,
                     __global ulong *L, __global ulong *output,
                     __global const char *addresses, int num_addresses,
                     __global const uchar *bloom_filter_bits, int bloom_filter_size, int bloom_filter_hash_count) {
  int gid = get_global_id(0);
  if (gid > 0)
    return;

  ulong inner_data[32] = {0};
  ulong outer_data[32] = {0};
  ulong hmacSeedOutput[8] = {0};

  ulong memHigh = H[0];
  ulong firstMem = L[0];
  ulong memLow = firstMem + gid;

  ulong mnemonicLong[16] = {0};
  ulong pbkdLong[16] = {0};
  uint seedNum[16] = {0};
  uchar mnemonicString[128] = {0};

  uint offset = 0;
  prepareSeedNumber(seedNum, memHigh, memLow);
  prepareSeedString(seedNum, mnemonicString, offset);
  ucharLong(mnemonicString, offset - 1, mnemonicLong, 0);

  #pragma unroll
  for (int lid = 0; lid < 16; lid++) {
    inner_data[lid] = mnemonicLong[lid] ^ IPAD;
    outer_data[lid] = mnemonicLong[lid] ^ OPAD;
  }

  outer_data[16] = 6655295901103053916;
  inner_data[16] = 7885351518267664739;
  inner_data[17] = 6442450944;
  outer_data[24] = 9223372036854775808;
  outer_data[31] = 1536;
  inner_data[31] = 1120;

  pbkdf2_hmac_sha512_long(inner_data, outer_data, pbkdLong);
  hmac_sha512_bitcoin_seed(pbkdLong, hmacSeedOutput);

  // Derive master private key from seed
  uchar master_private_key[32];
  for (int i = 0; i < 8; i++) {
    master_private_key[i * 4 + 0] = (hmacSeedOutput[i] >> 24) & 0xFF;
    master_private_key[i * 4 + 1] = (hmacSeedOutput[i] >> 16) & 0xFF;
    master_private_key[i * 4 + 2] = (hmacSeedOutput[i] >> 8) & 0xFF;
    master_private_key[i * 4 + 3] = (hmacSeedOutput[i] >> 0) & 0xFF;
  }

  // Derive public key
  Point public_key = ec_multiply(master_private_key);

  // Derive address
  uchar to_hash[33];
  to_hash[0] = 0x02 + (public_key.y.v[7] & 1);
  for(int i = 0; i < 32; i++) {
      to_hash[i+1] = (public_key.x.v[i/4] >> (8*(3-(i%4)))) & 0xff;
  }

  uchar sha256_result[32];
  sha256(to_hash, 33, sha256_result);

  uchar ripemd160_result[20];
  ripemd160(sha256_result, 32, ripemd160_result);

  // Bloom filter check
  if(bloom_filter_size > 0) {
      bool might_be_present = true;
      for (int i = 0; i < bloom_filter_hash_count; i++) {
          uint hash_val;
          sha256_hash_with_seed(ripemd160_result, 20, i, &hash_val);
          if ((bloom_filter_bits[ (hash_val % bloom_filter_size) / 8] & (1 << ((hash_val % bloom_filter_size) % 8))) == 0) {
              might_be_present = false;
              break;
          }
      }
      if(!might_be_present) {
          return;
      }
  }

  uchar address_with_version[21];
  address_with_version[0] = 0;
  for(int i=0; i<20; i++) {
      address_with_version[i+1] = ripemd160_result[i];
  }

  uchar checksum_hash[32];
  sha256(address_with_version, 21, checksum_hash);
  sha256(checksum_hash, 32, checksum_hash);

  uchar final_address[25];
  for(int i=0; i<21; i++) {
      final_address[i] = address_with_version[i];
  }
  for(int i=0; i<4; i++) {
      final_address[21+i] = checksum_hash[i];
  }

  char b58_address[35];
  to_base58(final_address, 25, b58_address);

  // Compare with database
  for(int i = 0; i < num_addresses; i++) {
      bool match = true;
      for(int j = 0; j < 34; j++) {
          if(b58_address[j] != addresses[i*35 + j]) {
              match = false;
              break;
          }
          if(b58_address[j] == 0) {
              break;
          }
      }
      if(match) {
          // Found a match
          // Write mnemonic to output
          for(int k=0; k<128; k++) {
              output[gid*128 + k] = mnemonicString[k];
          }
          // Write address to output
          for(int k=0; k<35; k++) {
              output[gid*128 + 128 + k] = b58_address[k];
          }
          return;
      }
  }
}
