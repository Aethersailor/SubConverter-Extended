// Compile-only checks against the cgo header for the selected target.
#include <libmihomo.h>

_Static_assert(sizeof(void *) * 8 == RUST_POINTER_WIDTH, "pointer size");
_Static_assert(sizeof(size_t) == sizeof(void *), "size_t");
_Static_assert(sizeof(int) == 4, "int");
_Static_assert(MRS_OK == 0 && MRS_INVALID == 1 &&
               MRS_OUTPUT_LIMIT == 2 && MRS_DECODE_LIMIT == 3, "MRS status");

#define CHECK(name, type) _Static_assert(_Generic(&name, type: 1, default: 0), #name)
CHECK(ReleaseUnusedMemory, void (*)(void));
CHECK(ConfigureConversionRuntime, void (*)(int));
CHECK(ResolveAgeRecipient, char *(*)(char *));
CHECK(EncryptAgeArmored, char *(*)(char *, char *));
CHECK(ConvertSubscription, char *(*)(char *));
CHECK(DecodeMrsRuleset, int (*)(char *, size_t, int, size_t, char **, size_t *));
CHECK(DecodeMrsRulesetWithBudget, int (*)(char *, size_t, int, size_t, size_t, char **, size_t *));
CHECK(FreeString, void (*)(char *));
