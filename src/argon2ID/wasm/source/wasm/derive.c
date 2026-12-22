#include "argon2.h"
#include <stdint.h>
#include <stddef.h>

static uint8_t *workspace;
static size_t workspace_size;
static int allocate(uint8_t **out, size_t n) {
    if (n > workspace_size) { *out = NULL; return -1; }
    *out = workspace;
    return 0;
}
static void release(uint8_t *ptr, size_t n) { (void)ptr; (void)n; }

int derive(uint8_t *pwd, uint32_t pwdlen, uint8_t *salt, uint32_t saltlen,
           uint8_t *secret, uint32_t secretlen, uint8_t *ad, uint32_t adlen,
           uint8_t *out, uint32_t outlen, uint32_t m, uint32_t t, uint32_t p,
           uint8_t *scratch, uint32_t scratch_len) {
    workspace = scratch;
    workspace_size = scratch_len;
    argon2_context c = {
      .out=out,.outlen=outlen,.pwd=pwd,.pwdlen=pwdlen,.salt=salt,.saltlen=saltlen,
      .secret=secret,.secretlen=secretlen,.ad=ad,.adlen=adlen,
      .m_cost=m,.t_cost=t,.lanes=p,.threads=1,.version=ARGON2_VERSION_13,
      .allocate_cbk=allocate,.free_cbk=release,
      .flags=ARGON2_FLAG_CLEAR_PASSWORD | ARGON2_FLAG_CLEAR_SECRET
    };
    int result=argon2_ctx(&c, Argon2_id);
    workspace=NULL;
    workspace_size=0;
    return result;
}
