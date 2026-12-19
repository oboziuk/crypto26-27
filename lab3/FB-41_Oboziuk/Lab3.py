from collections import Counter

# Алфавіт з 31 літери (ё -> е, ъ -> ь)
alphabet = "абвгдежзийклмнопрстуфхцчшщыьэюя"
m = len(alphabet)
m2 = m * m  # 961

# Топ-5 найчастіших біграм російської мови (за методичкою)
ru_top_bigrams = ["ст", "но", "то", "на", "ен"]

# Часті та рідкісні літери російської мови для автоматичного розпізнавача
common_letters = "оеаинтсрвл"
rare_letters = "фщэю"


def clean_text(text):
    text = text.lower()
    text = text.replace("ё", "е")
    text = text.replace("ъ", "ь")
    result = ""
    for ch in text:
        if ch in alphabet:
            result = result + ch
    return result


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
    a = a % n
    g, x, _ = egcd(a, n)
    if g != 1:
        return None
    return x % n


def solve_linear_congruence(a, b, n):
    # Розв'язує a * x = b (mod n) і повертає список усіх розв'язків у [0, n-1]
    a = a % n
    b = b % n
    g, _, _ = egcd(a, n)

    if b % g != 0:
        return []

    a1 = a // g
    b1 = b // g
    n1 = n // g

    inv_a1 = mod_inverse(a1, n1)
    x0 = (b1 * inv_a1) % n1

    solutions = []
    for k in range(g):
        solutions.append((x0 + k * n1) % n)

    return solutions


def bigram_to_num(bg):
    first = alphabet.index(bg[0])
    second = alphabet.index(bg[1])
    return first * m + second


def num_to_bigram(num):
    first = num // m
    second = num % m
    return alphabet[first] + alphabet[second]


def get_top_bigrams(text, top_n=5):
    counts = {}
    for i in range(0, len(text) - 1, 2):
        bg = text[i] + text[i + 1]
        counts[bg] = counts.get(bg, 0) + 1

    sorted_items = sorted(counts.items(), key=lambda item: item[1], reverse=True)
    return sorted_items[:top_n], len(text) // 2


def decrypt_affine_bigram(cipher_text, a, b):
    inv_a = mod_inverse(a, m2)
    if inv_a is None:
        return None

    result = ""
    for i in range(0, len(cipher_text) - 1, 2):
        y = bigram_to_num(cipher_text[i] + cipher_text[i + 1])
        x = (inv_a * (y - b)) % m2
        result = result + num_to_bigram(x)

    return result


def text_score(text):
    # Оцінка змістовності: частка частих літер мінус подвоєна частка рідкісних
    if len(text) == 0:
        return -1.0
    counts = Counter(text)
    common_rate = sum(counts[ch] for ch in common_letters) / len(text)
    rare_rate = sum(counts[ch] for ch in rare_letters) / len(text)
    return common_rate - 2.0 * rare_rate


with open("11.txt", "r", encoding="utf-8") as f:
    raw_cipher = f.read()

cipher = clean_text(raw_cipher)
top5, total_bg = get_top_bigrams(cipher, 5)
ct_top_bigrams = [bg for bg, _ in top5]

print("Довжина шифртексту:", len(cipher), "| Кількість біграм:", total_bg)
print("5 найчастіших біграм шифртексту:", top5)

# Перебір пар біграм з топ-5 мови та топ-5 шифртексту
checked_keys = set()
results = []

for i in range(len(ru_top_bigrams)):
    for j in range(len(ru_top_bigrams)):
        if i == j:
            continue
        for u in range(len(ct_top_bigrams)):
            for v in range(len(ct_top_bigrams)):
                if u == v:
                    continue

                x1 = bigram_to_num(ru_top_bigrams[i])
                x2 = bigram_to_num(ru_top_bigrams[j])
                y1 = bigram_to_num(ct_top_bigrams[u])
                y2 = bigram_to_num(ct_top_bigrams[v])

                a_candidates = solve_linear_congruence((x1 - x2) % m2, (y1 - y2) % m2, m2)
                for a in a_candidates:
                    if mod_inverse(a, m2) is None:
                        continue
                    b = (y1 - a * x1) % m2
                    if (a, b) in checked_keys:
                        continue
                    checked_keys.add((a, b))

                    plain = decrypt_affine_bigram(cipher, a, b)
                    if plain is not None:
                        sc = text_score(plain)
                        results.append((sc, a, b, plain))

results.sort(key=lambda item: item[0], reverse=True)

print("\nНайкращі кандидати на ключ:")
for sc, a, b, plain in results[:3]:
    print(f"a = {a}, b = {b} | оцінка = {sc:.4f} | початок: {plain[:120]}")

best_score, best_a, best_b, best_plain = results[0]
print("\nФінальний ключ: a =", best_a, ", b =", best_b)
print("Початок розшифрованого тексту (500 символів):")
print(best_plain[:500])