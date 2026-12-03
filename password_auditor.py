import math
import secrets
import string
import tkinter as tk
from tkinter import ttk

ENHANCEMENT_FACTOR = 1.3
MIN_PASSWORD_LENGTH = 12
TARGET_ENTROPY_BITS = 80
STRONG_PASSWORD_TARGET_ENTROPY_BITS = 140
MAX_GENERATED_PASSWORD_LENGTH = 37
GENERATED_WORD_COUNT = 2
GENERATED_SUFFIX_LENGTH = 16
GENERATED_SUFFIX_GROUP_LENGTH = 4
GENERATED_EMBEDDED_CHARACTER_COUNT = 4
GENERATED_EMBEDDED_CHARACTERS = string.digits + string.punctuation.replace("-", "")
GENERATED_SUFFIX_GROUP_COUNT = (
    GENERATED_SUFFIX_LENGTH + GENERATED_SUFFIX_GROUP_LENGTH - 1
) // GENERATED_SUFFIX_GROUP_LENGTH
MAX_GENERATED_WORD_LENGTH = (
    MAX_GENERATED_PASSWORD_LENGTH
    - GENERATED_SUFFIX_LENGTH
    - GENERATED_EMBEDDED_CHARACTER_COUNT
    - GENERATED_WORD_COUNT
    - GENERATED_SUFFIX_GROUP_COUNT
    + 1
) // GENERATED_WORD_COUNT
GENERATED_CHARACTERS = string.ascii_letters + string.digits + string.punctuation
WORDS = (
    "acorn", "amber", "apron", "arctic", "artist", "aspen", "atlas", "basin",
    "beacon", "birch", "bison", "breeze", "brook", "cactus", "canvas", "cedar",
    "cherry", "cinder", "citrus", "clover", "cobalt", "comet", "coral", "daisy",
    "delta", "desert", "eagle", "echo", "ember", "falcon", "fern",
    "fig", "forest", "fossil", "galaxy", "garlic", "garden", "ginger",
    "goblet", "harbor", "hazel", "honey", "igloo", "indigo", "island",
    "jigsaw", "kettle", "kiwi", "lemon", "locust", "marble", "meadow",
    "nectar", "north", "ocean", "olive", "onyx", "orchid", "otter", "paper",
    "pebble", "pepper", "petal", "picnic", "pine", "planet", "plum", "pocket",
    "pollen", "poppy", "puzzle", "quartz", "radish", "raven", "river", "robin",
    "sandal", "shadow", "silver", "sprout", "spruce", "teacup", "timber", "tulip",
    "airport", "apricot", "avocado", "backpack", "battery", "blossom", "bluebird",
    "campfire", "captain", "compass", "diamond", "dolphin", "emerald", "evening",
    "example", "factory", "freedom", "glacier", "harmony", "holiday", "journey",
    "lantern", "library", "machine", "magical", "mystery", "octopus", "phoenix",
    "rainbow", "science", "seaside", "silence", "sunrise", "teacher", "uniform",
    "village", "whisper", "wildlife", "yearbook", "baseball", "birthday", "calendar",
    "computer", "elephant", "football", "gardener", "handmade", "honeybee",
    "islander", "mushroom", "musician", "painting", "platinum", "raincoat",
    "sandwich", "snowfall", "terminal", "tomorrow", "triangle", "ultimate",
    "wildwood", "wishlist", "workshop", "bookcase", "daylight", "dogwood",
    "favorite", "jealousy", "keyboard", "pavement", "starting", "twilight",
    "valuable", "warrior", "weekday",
)
GENERATABLE_WORDS = tuple(
    word for word in WORDS if len(word) <= MAX_GENERATED_WORD_LENGTH
)
MEMORABLE_TARGET_ENTROPY_BITS = 65
MEMORABLE_SUBSTITUTIONS = {
    "a": "4",
    "e": "3",
    "i": "1",
    "o": "0",
    "s": "5",
}
MEMORABLE_MAX_REPLACEMENTS = 3
MEMORABLE_SYMBOL_COUNT = 2
MEMORABLE_SYMBOLS = string.punctuation.replace("-", "")
MEMORABLE_PROFILES = (
    ("More memorable (1 digit)", 1, "!?"),
    ("Balanced (2 digits)", 2, "!@#$%"),
    ("Less memorable (3 digits)", 3, MEMORABLE_SYMBOLS),
)
MEMORABLE_MIN_PASSWORD_LENGTH = 13
MEMORABLE_MAX_PASSWORD_LENGTH = 18
MEMORABLE_MIN_WORD_LENGTH = 5
MEMORABLE_MAX_WORD_LENGTH = (
    MEMORABLE_MAX_PASSWORD_LENGTH - MEMORABLE_SYMBOL_COUNT
) // GENERATED_WORD_COUNT
MEMORABLE_MIN_WORD_PAIR_LENGTH = (
    MEMORABLE_MIN_PASSWORD_LENGTH - MEMORABLE_SYMBOL_COUNT
)
MEMORABLE_WORDS = tuple(
    word for word in WORDS
    if MEMORABLE_MIN_WORD_LENGTH <= len(word) <= MEMORABLE_MAX_WORD_LENGTH
    and sum(char in MEMORABLE_SUBSTITUTIONS for char in word[1:]) >= 2
)
MEMORABLE_WORD_PAIRS = tuple(
    (first_word, second_word)
    for first_word in MEMORABLE_WORDS
    for second_word in MEMORABLE_WORDS
    if first_word != second_word
    and len(first_word) + len(second_word) >= MEMORABLE_MIN_WORD_PAIR_LENGTH
)


def generate_password():
    """Generate a word-anchored password with random characters embedded in words."""
    randomizer = secrets.SystemRandom()
    words = randomizer.sample(GENERATABLE_WORDS, GENERATED_WORD_COUNT)
    words[0] = words[0].capitalize()

    embedded_characters = [
        randomizer.choice(GENERATED_EMBEDDED_CHARACTERS)
        for _ in range(GENERATED_EMBEDDED_CHARACTER_COUNT)
    ]
    for word_index, word in enumerate(words):
        insertion_positions = sorted(
            randomizer.sample(
                range(1, len(word)),
                GENERATED_EMBEDDED_CHARACTER_COUNT // GENERATED_WORD_COUNT,
            ),
            reverse=True,
        )
        for position in insertion_positions:
            char = embedded_characters.pop()
            word = word[:position] + char + word[position:]
        words[word_index] = word

    while True:
        suffix = "".join(
            randomizer.choice(GENERATED_CHARACTERS)
            for _ in range(GENERATED_SUFFIX_LENGTH)
        )
        if any(char in string.digits for char in suffix):
            break
    grouped_suffix = "-".join(
        suffix[index:index + GENERATED_SUFFIX_GROUP_LENGTH]
        for index in range(0, GENERATED_SUFFIX_LENGTH, GENERATED_SUFFIX_GROUP_LENGTH)
    )
    return "-".join([*words, grouped_suffix])


def generated_password_entropy():
    """Estimate entropy from word, insertion-position, and character choices."""
    word_choice_count = math.factorial(len(GENERATABLE_WORDS)) // math.factorial(
        len(GENERATABLE_WORDS) - GENERATED_WORD_COUNT
    )
    average_position_entropy = (
        GENERATED_WORD_COUNT
        * sum(
            math.log2(
                math.comb(
                    len(word) - 1,
                    GENERATED_EMBEDDED_CHARACTER_COUNT // GENERATED_WORD_COUNT,
                )
            )
            for word in GENERATABLE_WORDS
        )
        / len(GENERATABLE_WORDS)
    )
    embedded_character_entropy = (
        GENERATED_EMBEDDED_CHARACTER_COUNT
        * math.log2(len(GENERATED_EMBEDDED_CHARACTERS))
    )
    suffix_choice_count = (
        len(GENERATED_CHARACTERS) ** GENERATED_SUFFIX_LENGTH
        - (len(GENERATED_CHARACTERS) - len(string.digits)) ** GENERATED_SUFFIX_LENGTH
    )
    return (
        math.log2(word_choice_count)
        + average_position_entropy
        + embedded_character_entropy
        + math.log2(suffix_choice_count)
    )


def generate_memorable_password(
    replacement_count=MEMORABLE_MAX_REPLACEMENTS,
    symbol_alphabet=MEMORABLE_SYMBOLS,
):
    """Generate two capitalized words with configurable substitutions."""
    randomizer = secrets.SystemRandom()
    words = list(randomizer.choice(MEMORABLE_WORD_PAIRS))
    replaceable_positions = [
        (word_index, character_index)
        for word_index, word in enumerate(words)
        for character_index, character in enumerate(word)
        if character_index != 0 and character in MEMORABLE_SUBSTITUTIONS
    ]
    for word_index, character_index in randomizer.sample(
        replaceable_positions,
        replacement_count,
    ):
        word = words[word_index]
        words[word_index] = (
            word[:character_index]
            + MEMORABLE_SUBSTITUTIONS[word[character_index]]
            + word[character_index + 1:]
        )
    words = [word.capitalize() for word in words]
    symbols = [
        randomizer.choice(symbol_alphabet)
        for _ in range(MEMORABLE_SYMBOL_COUNT)
    ]
    return (
        f"{words[0]}{symbols[0]}"
        f"{words[1]}{symbols[1]}"
    )


def memorable_password_entropy(
    replacement_count=MEMORABLE_MAX_REPLACEMENTS,
    symbol_alphabet=MEMORABLE_SYMBOLS,
):
    """Estimate entropy from word, substitution-position, and symbol choices."""
    pair_count = len(MEMORABLE_WORD_PAIRS)
    word_choice_entropy = math.log2(pair_count)
    substitution_position_entropy = 0.0

    for first_word, second_word in MEMORABLE_WORD_PAIRS:
        first_word_positions = sum(
            character in MEMORABLE_SUBSTITUTIONS
            for character in first_word[1:]
        )
        second_word_positions = sum(
            character in MEMORABLE_SUBSTITUTIONS
            for character in second_word[1:]
        )
        substitution_position_entropy += math.log2(
            math.comb(
                first_word_positions + second_word_positions,
                replacement_count,
            )
        )

    substitution_position_entropy /= pair_count
    symbol_entropy = MEMORABLE_SYMBOL_COUNT * math.log2(len(symbol_alphabet))
    return word_choice_entropy + substitution_position_entropy + symbol_entropy


def estimate_password_entropy(password):
    """Estimate entropy from character classes; this does not detect patterns."""
    character_pool_size = 0
    if any(char in string.ascii_lowercase for char in password):
        character_pool_size += len(string.ascii_lowercase)
    if any(char in string.ascii_uppercase for char in password):
        character_pool_size += len(string.ascii_uppercase)
    if any(char in string.digits for char in password):
        character_pool_size += len(string.digits)
    if any(char in string.punctuation for char in password):
        character_pool_size += len(string.punctuation)

    if not password or character_pool_size == 0:
        return 0.0
    return len(password) * math.log2(character_pool_size)


def enhance_password(password):
    """Keep 75% of the original prefix and add random characters to reach 80 bits."""
    randomizer = secrets.SystemRandom()
    preserved_length = math.ceil(len(password) * 0.75)
    preserved_password = password[:preserved_length]
    added_characters = []
    character_classes = (
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
        string.punctuation,
    )

    for character_class in character_classes:
        if not any(char in character_class for char in preserved_password):
            added_characters.append(randomizer.choice(character_class))

    while True:
        candidate = preserved_password + "".join(added_characters)
        if estimate_password_entropy(candidate) >= TARGET_ENTROPY_BITS:
            break
        added_characters.append(randomizer.choice(GENERATED_CHARACTERS))

    randomizer.shuffle(added_characters)
    return preserved_password + "".join(added_characters)


def entropy_strength_percentage(entropy_bits, target_bits=TARGET_ENTROPY_BITS):
    return min(entropy_bits / target_bits * 100, 100)


def should_offer_password_enhancement(entropy_bits):
    return entropy_bits < TARGET_ENTROPY_BITS


def password_audit_report(
    password,
    entropy_bits,
    estimate_type,
    target_bits=TARGET_ENTROPY_BITS,
):
    report = [f"Entropy estimate ({estimate_type}): {entropy_bits:.1f} bits"]
    if estimate_type == "character-set estimate":
        report.append(
            "Note: This estimate does not account for predictable patterns "
            "or breached passwords."
        )


print("Password Strength and Policy Auditor")

choice = input("Choose an option: [1] Check a password [2] Generate a password: ")
if choice == "1":
    password = input("Enter a password: ")
    entropy_bits = estimate_password_entropy(password)
    estimate_type = "character-set estimate (length × log₂(pool size))"
elif choice == "2":
    password = generate_password()
    entropy_bits = generated_password_entropy()
    estimate_type = "passphrase generation choices"
    print(f"Generated password: {password}")
else:
    print("Invalid option. Choose 1 or 2.")
    raise SystemExit(1)

report_entropy(entropy_bits, estimate_type)

# Length Check
if len(password) >= MIN_PASSWORD_LENGTH:
    print("✅ Length requirement met")
else:
    print("❌ Password must be at least 12 characters")

# Uppercase Check
if any(char.isupper() for char in password):
    print("✅ Contains uppercase letter")
else:
    print("❌ Missing uppercase letter")

# Lowercase Check
if any(char.islower() for char in password):
    print("✅ Contains lowercase letter")
else:
    print("❌ Missing lowercase letter")

# Number Check
if any(char.isdigit() for char in password):
    print("✅ Contains number")
else:
    print("❌ Missing number")





print("Password Strength and Policy Auditor")

choice = input("Choose an option: [1] Check a password [2] Generate a password: ")
if choice == "1":
    password = input("Enter a password: ")
    entropy_bits = estimate_password_entropy(password)
    estimate_type = "character-set estimate (length × log₂(pool size))"
elif choice == "2":
    password = generate_password()
    entropy_bits = generated_password_entropy()
    estimate_type = "passphrase generation choices"
    print(f"Generated password: {password}")
else:
    print("Invalid option. Choose 1 or 2.")
    raise SystemExit(1)

report_entropy(entropy_bits, estimate_type)





#Enhancing a user-typed password to reach higher entropy estimate
report_entropy(entropy_bits, estimate_type)
run_policy_checks(password)

# Enhancement option (only for passwords the user entered)
if choice == "1" and password:
    enhance = input(
        "\nWould you like to enhance this password to make it 30% stronger? [Y/N]: "
    )
    if enhance.strip().lower() in ("y", "yes"):
        enhanced_password = enhance_password(password)
        enhanced_bits = estimate_password_entropy(enhanced_password)
        improvement = (enhanced_bits / entropy_bits - 1) * 100
        print(f"\nEnhanced password: {enhanced_password}")
        print(f"Improvement: {entropy_bits:.1f} -> {enhanced_bits:.1f} bits (+{improvement:.0f}%)")
        report_entropy(enhanced_bits, "character-set estimate (length × log₂(pool size))")
        run_policy_checks(enhanced_password)
elif choice == "1":
    print("Nothing to enhance: the password is empty.")