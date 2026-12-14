/**
 * The ASCII classes the profile's grammars name (shared/schemas/README.md), read by UTF-16 code unit: the text
 * validators of `codec.ts` and `hash.ts` read each unit once against them.
 */

/** Whether the code unit `c` is `[0-9]`. */
export const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;

/** Whether the code unit `c` is `[a-z0-9]`. */
export const isLowerDigit = (c: number): boolean => isDigit(c) || (c >= 0x61 && c <= 0x7a);
