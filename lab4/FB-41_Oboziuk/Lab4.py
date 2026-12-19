import random

# Малі прості числа для попереднього тесту пробних ділень
SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
    53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113
]


def mod_pow(x, a, m):
    # Швидке піднесення x^a mod m (схема Горнера / двійковий метод)
    y = 1
    x = x % m
    while a > 0:
        if a % 2 == 1:
            y = (y * x) % m
        x = (x * x) % m
        a = a // 2
    return y


def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a


def egcd(a, b):
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def mod_inverse(a, n):
    g, x, _ = egcd(a % n, n)
    if g != 1:
        return None
    return x % n


def trial_division(p):
    # Попередній тест пробних ділень на малі прості числа
    for sp in SMALL_PRIMES:
        if p == sp:
            return True
        if p % sp == 0:
            return False
    return True


def miller_rabin_test(p, k=20, return_trace=False):
    # Повертає True, якщо p імовірно просте; False, якщо складене
    if p < 2:
        return (False, None) if return_trace else False
    if p in (2, 3):
        return (True, None) if return_trace else True
    if p % 2 == 0:
        return (False, None) if return_trace else False

    # Розклад p - 1 = d * 2^s
    d = p - 1
    s = 0
    while d % 2 == 0:
        d = d // 2
        s = s + 1

    trace = None
    for round_idx in range(k):
        x = random.randrange(2, p - 1)
        if gcd(x, p) > 1:
            return (False, None) if return_trace else False

        xr = mod_pow(x, d, p)
        round_log = {
            "base_x": x,
            "d": d,
            "s": s,
            "x_d_mod_p": xr,
            "squares": []
        }

        if xr == 1 or xr == p - 1:
            if return_trace and trace is None:
                round_log["result"] = "сильно псевдопросте на кроці 2.1"
                trace = round_log
            continue

        is_strong_pseudo = False
        for r in range(1, s):
            xr = (xr * xr) % p
            round_log["squares"].append((r, xr))
            if xr == p - 1:
                is_strong_pseudo = True
                round_log["result"] = f"сильно псевдопросте на кроці 2.2 (r={r}, x_r = -1 mod p)"
                break
            if xr == 1:
                break

        if not is_strong_pseudo:
            return (False, None) if return_trace else False

        if return_trace and trace is None:
            trace = round_log

    return (True, trace) if return_trace else True


def generate_prime(bits=256):
    # Шукає просте число довжини bits біт та зберігає відкинуті кандидати
    low = 1 << (bits - 1)
    high = (1 << bits) - 1
    rejected_trial = []
    rejected_mr = []

    while True:
        cand = random.randint(low, high)
        if cand % 2 == 0:
            cand = cand + 1

        if not trial_division(cand):
            if len(rejected_trial) < 3:
                rejected_trial.append(cand)
            continue

        is_prime, trace = miller_rabin_test(cand, k=20, return_trace=True)
        if is_prime:
            return cand, rejected_trial, rejected_mr, trace
        else:
            if len(rejected_mr) < 3:
                rejected_mr.append(cand)


# ---- 7 високорівневих процедур RSA ----

def GenerateKeyPair(bits=256):
    # Повертає (pub_key, priv_key, info)
    # pub_key = (n, e), priv_key = (d, p, q)
    p, rej_t1, rej_mr1, trace_p = generate_prime(bits)
    q, rej_t2, rej_mr2, _ = generate_prime(bits)
    while q == p:
        q, _, _, _ = generate_prime(bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537  # 2^16 + 1
    if e >= phi or gcd(e, phi) != 1:
        e = random.randrange(3, phi - 1, 2)
        while gcd(e, phi) != 1:
            e = random.randrange(3, phi - 1, 2)

    d = mod_inverse(e, phi)
    pub_key = (n, e)
    priv_key = (d, p, q)
    info = {
        "phi": phi,
        "rejected_trial": rej_t1 + rej_t2,
        "rejected_mr": rej_mr1 + rej_mr2,
        "trace_p": trace_p
    }
    return pub_key, priv_key, info


def Encrypt(message, pub_key):
    n, e = pub_key
    return mod_pow(message, e, n)


def Decrypt(ciphertext, priv_key):
    d, p, q = priv_key
    n = p * q
    return mod_pow(ciphertext, d, n)


def Sign(message, priv_key):
    d, p, q = priv_key
    n = p * q
    return mod_pow(message, d, n)


def Verify(message, signature, pub_key):
    n, e = pub_key
    return mod_pow(signature, e, n) == (message % n)


def SendKey(k, priv_A, pub_B):
    d_A, p_A, q_A = priv_A
    n_A = p_A * q_A
    n_B, e_B = pub_B

    if n_B < n_A:
        raise ValueError("Умова протоколу не виконана: потрібно n_B >= n_A!")

    S = Sign(k, priv_A)
    k1 = Encrypt(k, pub_B)
    S1 = Encrypt(S, pub_B)
    return k1, S1, S


def ReceiveKey(k1, S1, priv_B, pub_A):
    k = Decrypt(k1, priv_B)
    S = Decrypt(S1, priv_B)
    is_valid = Verify(k, S, pub_A)
    return k, S, is_valid


# ---- Демонстрація роботи ----
pub_A, priv_A, info_A = GenerateKeyPair(256)
pub_B, priv_B, info_B = GenerateKeyPair(256)

# Забезпечуємо умову n_A <= n_B
if pub_A[0] > pub_B[0]:
    pub_A, pub_B = pub_B, pub_A
    priv_A, priv_B = priv_B, priv_A
    info_A, info_B = info_B, info_A

n_A, e_A = pub_A
d_A, p_A, q_A = priv_A
n_B, e_B = pub_B
d_B, p_B, q_B = priv_B

print("=== Абонент A ===")
print("p =", hex(p_A))
print("q =", hex(q_A))
print("n =", hex(n_A))
print("e =", e_A)
print("d =", hex(d_A))
print("Перевірка (e*d) mod phi(n) == 1:", (e_A * d_A) % info_A["phi"] == 1)

print("\n=== Абонент B ===")
print("p1 =", hex(p_B))
print("q1 =", hex(q_B))
print("n1 =", hex(n_B))
print("e1 =", e_B)
print("d1 =", hex(d_B))
print("Умова n_A <= n_B:", n_A <= n_B)

print("\n=== Тест Міллера-Рабіна (1 раунд для p_A) ===")
tr = info_A["trace_p"]
print("Основа x =", hex(tr["base_x"]))
print("s =", tr["s"], "| d =", hex(tr["d"]))
print("x^d mod p =", hex(tr["x_d_mod_p"]))
print("Результат:", tr["result"])

# Шифрування та підпис для A
M_A = random.randint(2, n_A - 1)
C_A = Encrypt(M_A, pub_A)
dec_A = Decrypt(C_A, priv_A)
S_A = Sign(M_A, priv_A)
ver_A = Verify(M_A, S_A, pub_A)
print("\n=== Операції для A ===")
print("M_A == Decrypt(Encrypt(M_A)):", M_A == dec_A)
print("Verify(M_A, Sign(M_A)):", ver_A)

# Протокол розсилання ключа A -> B
k = random.randint(2, n_A - 1)
k1, S1, S = SendKey(k, priv_A, pub_B)
k_rec, S_rec, auth_ok = ReceiveKey(k1, S1, priv_B, pub_A)
print("\n=== Протокол передачі ключа A -> B ===")
print("k == k_rec:", k == k_rec)
print("S == S_rec:", S == S_rec)
print("Автентичність відправника підтверджено:", auth_ok)