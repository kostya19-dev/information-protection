def multiply(a, b):
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 255
        b >>= 1
    return result


def inverse(a):
    result, power = 1, 254
    while power:
        if power & 1:
            result = multiply(result, a)
        a = multiply(a, a)
        power >>= 1
    return result


def rotate(a, n):
    return ((a << n) | (a >> (8 - n))) & 255


def make_sboxes():
    forward, backward = [], [0] * 256
    for value in range(256):
        x = inverse(value)
        y = x ^ rotate(x, 1) ^ rotate(x, 2) ^ rotate(x, 3) ^ rotate(x, 4) ^ 0x63
        forward.append(y)
        backward[y] = value
    return tuple(forward), tuple(backward)


SBOX, INV_SBOX = make_sboxes()


def key_expansion(key):
    if len(key) != 16:
        raise ValueError("AES-128 requires a 16-byte key")
    expanded, rcon = list(key), 1
    while len(expanded) < 176:
        word = expanded[-4:]
        if len(expanded) % 16 == 0:
            word = [SBOX[x] for x in word[1:] + word[:1]]
            word[0] ^= rcon
            rcon = multiply(rcon, 2)
        for value in word:
            expanded.append(expanded[-16] ^ value)
    return [expanded[i:i + 16] for i in range(0, 176, 16)]


def add_round_key(state, key):
    return [x ^ y for x, y in zip(state, key)]


def sub_bytes(state, backward=False):
    box = INV_SBOX if backward else SBOX
    return [box[x] for x in state]


def shift_rows(state, backward=False):
    direction = -1 if backward else 1
    return [state[4 * ((column + direction * row) % 4) + row]
            for column in range(4) for row in range(4)]


def mix_columns(state, backward=False):
    factors = (14, 11, 13, 9) if backward else (2, 3, 1, 1)
    result = []
    for column in range(4):
        values = state[4 * column:4 * column + 4]
        for row in range(4):
            value = 0
            for index in range(4):
                value ^= multiply(values[index], factors[(index - row) % 4])
            result.append(value)
    return result


class AES128:
    def __init__(self, key):
        self.round_keys = key_expansion(key)

    def encrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("AES requires a 16-byte block")
        state = add_round_key(list(block), self.round_keys[0])
        for round_number in range(1, 11):
            state = shift_rows(sub_bytes(state))
            if round_number != 10:
                state = mix_columns(state)
            state = add_round_key(state, self.round_keys[round_number])
        return bytes(state)

    def decrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("AES requires a 16-byte block")
        state = add_round_key(list(block), self.round_keys[10])
        for round_number in range(9, -1, -1):
            state = sub_bytes(shift_rows(state, True), True)
            state = add_round_key(state, self.round_keys[round_number])
            if round_number != 0:
                state = mix_columns(state, True)
        return bytes(state)
