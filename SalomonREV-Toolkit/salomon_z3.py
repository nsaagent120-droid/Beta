#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# SALOMON REV — Solveur z3 pour la déobfuscation
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
# 1) clé XOR multi-octets retrouvée par contraintes (plaintext connu)
# 2) prédicats opaques : résolution de conditions toujours vraies/fausses
import argparse, sys
try:
    import z3
except ImportError:
    sys.exit("installez z3-solver : pip install z3-solver")

def solve_xor_key(cipher, plain, keylen=4):
    """Trouve une clé XOR répétée connaissant une partie du plaintext."""
    k = [z3.BitVec(f"k{i}", 8) for i in range(keylen)]
    s = z3.Solver()
    for i, (c, p) in enumerate(zip(cipher, plain)):
        s.add(c ^ k[i % keylen] == p)
    if s.check() == z3.sat:
        m = s.model()
        return bytes(m[b].as_long() for b in k)
    return None

def opaque_predicate():
    """Résout x,y > 0 tels que x² - 6xy + y² == (x-y)² - 4xy (toujours vrai)."""
    x, y = z3.Ints("x y")
    s = z3.Solver()
    s.add(x > 0, y > 0)
    s.add(x*x - 6*x*y + y*y != (x-y)*(x-y) - 4*x*y)  # on cherche un contre-exemple
    return s.check() == z3.unsat   # unsat => le prédicat est opaque (toujours vrai)

def solve_constraints_demo():
    """Démo : valeurs de registres candidates (déobfuscation de flot de contrôle)."""
    a, b = z3.BitVecs("a b", 32)
    s = z3.Solver()
    # valeurs garanties satisfaisables : a=0x11112222 b=0x33334444
    s.add(a ^ b == 0x22226666, a + b == 0x44446666, a != b)
    if s.check() == z3.sat:
        m = s.model()
        return hex(m[a].as_long()), hex(m[b].as_long())
    return None

def main():
    ap = argparse.ArgumentParser(description="SALOMON REV — z3 déobfuscation")
    ap.add_argument("--xor", nargs=2, metavar=("CIPHER_HEX", "PLAIN"),
                    help="retrouve une clé XOR (4 octets) — ex: 4d5a... 'MZ'")
    ap.add_argument("--keylen", type=int, default=4)
    ap.add_argument("--demo", action="store_true", help="exécute les démonstrations")
    args = ap.parse_args()

    if args.xor:
        cipher = bytes.fromhex(args.xor[0])
        plain = args.xor[1].encode()
        key = solve_xor_key(cipher, plain, args.keylen)
        print("clé XOR trouvée :", key.hex() if key else "aucune")
        return 0

    if args.demo:
        # démo 1 : clé XOR (chiffré = "MZ.." ^ clé 4 octets)
        key = bytes([0x5A, 0xA5, 0x13, 0x37])
        plain = b"MZ\x90\x00\x03\x00\x00\x00"
        cipher = bytes(c ^ key[i % 4] for i, c in enumerate(plain))
        found = solve_xor_key(cipher, plain, 4)
        print(f"[démo 1] clé XOR réelle={key.hex()} → z3 retrouve {found.hex() if found else 'X'}",
              "OK" if found == key else "ÉCHEC")

        # démo 2 : prédicat opaque
        print("[démo 2] prédicat opaque (toujours vrai) confirmé par z3 :", opaque_predicate())

        # démo 3 : contraintes flot de contrôle
        print("[démo 3] registres solution :", solve_constraints_demo())
    return 0

if __name__ == "__main__":
    sys.exit(main())
