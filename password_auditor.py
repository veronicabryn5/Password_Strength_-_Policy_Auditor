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
    """Keep 75% of the original prefix and add random characters to improve it."""
    randomizer = secrets.SystemRandom()
    preserved_length = math.ceil(len(password) * 0.75)
    preserved_password = password[:preserved_length]
    target_bits = enhancement_target_bits(password)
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
        if estimate_password_entropy(candidate) >= target_bits:
            break
        added_characters.append(randomizer.choice(GENERATED_CHARACTERS))

    randomizer.shuffle(added_characters)
    return preserved_password + "".join(added_characters)


def enhancement_target_bits(password):
    return max(
        TARGET_ENTROPY_BITS,
        math.ceil(estimate_password_entropy(password) * ENHANCEMENT_FACTOR),
    )


def entropy_strength_percentage(entropy_bits, target_bits=TARGET_ENTROPY_BITS):
    return min(entropy_bits / target_bits * 100, 100)


def should_offer_password_enhancement(password, entropy_bits):
    return bool(password) and entropy_bits < TARGET_ENTROPY_BITS


def password_audit_report(
    password,
    entropy_bits,
    estimate_type,
    target_bits=TARGET_ENTROPY_BITS,
):
    report = [f"Entropy estimate ({estimate_type}): {entropy_bits:.1f} bits"]
    if "character-set estimate" in estimate_type:
        report.append(
            "Note: This estimate does not account for predictable patterns "
            "or breached passwords."
        )

    if len(password) >= MIN_PASSWORD_LENGTH:
        report.append("PASS: Length requirement met")
    else:
        report.append("FAIL: Password must be at least 12 characters")

    if any(char.isupper() for char in password):
        report.append("PASS: Contains uppercase letter")
    else:
        report.append("FAIL: Missing uppercase letter")

    if any(char.islower() for char in password):
        report.append("PASS: Contains lowercase letter")
    else:
        report.append("FAIL: Missing lowercase letter")

    if any(char.isdigit() for char in password):
        report.append("PASS: Contains number")
    else:
        report.append("FAIL: Missing number")

    if entropy_bits >= target_bits:
        report.append(
            f"PASS: Strength requirement met "
            f"({target_bits}-bit entropy target)"
        )
    else:
        report.append(f"FAIL: Strength below target ({target_bits} bits)")
    return "\n".join(report)


def main():
    root = tk.Tk()
    root.title("Password Auditor")
    root.geometry("560x480")
    root.minsize(480, 420)

    content = ttk.Frame(root, padding=24)
    content.pack(fill="both", expand=True)

    ttk.Label(
        content,
        text="Password Auditor",
        font=("TkDefaultFont", 20, "bold"),
    ).pack(pady=(0, 12))
    ttk.Label(
        content,
        text="Choose how you would like to check your password:",
    ).pack(pady=(0, 14))

    choices = ttk.Frame(content)
    choices.pack(fill="x", pady=(0, 18))

    memorable_options_frame = ttk.LabelFrame(
        content,
        text="Memorable password style",
        padding=8,
    )
    ttk.Label(
        memorable_options_frame,
        text="More random changes increase strength but are harder to remember.",
    ).pack(anchor="w", pady=(0, 6))

    password_var = tk.StringVar()
    audited_password_var = tk.StringVar()
    generated_var = tk.StringVar()
    strength_var = tk.StringVar()
    report_var = tk.StringVar()

    input_frame = ttk.Frame(content)
    ttk.Label(input_frame, text="Enter your password:").pack(anchor="w")
    password_entry = ttk.Entry(input_frame, textvariable=password_var, show="*")
    password_entry.pack(fill="x", pady=(6, 10))

    output_frame = ttk.Frame(content)
    ttk.Label(
        output_frame,
        textvariable=generated_var,
        font=("TkDefaultFont", 12, "bold"),
        wraplength=500,
    ).pack(anchor="w", pady=(0, 10))
    ttk.Label(
        output_frame,
        textvariable=strength_var,
        font=("TkDefaultFont", 11, "bold"),
    ).pack(anchor="w")
    strength_bar = ttk.Progressbar(
        output_frame,
        maximum=100,
        mode="determinate",
    )
    strength_bar.pack(fill="x", pady=(4, 12))
    ttk.Label(
        output_frame,
        text="Password checks",
        font=("TkDefaultFont", 10, "bold"),
    ).pack(anchor="w", pady=(0, 4))
    ttk.Label(
        output_frame,
        textvariable=report_var,
        justify="left",
        wraplength=500,
    ).pack(anchor="w")

    def show_audit_result(password, entropy_bits, estimate_type, target_bits):
        audited_password_var.set(password)
        strength_percentage = entropy_strength_percentage(
            entropy_bits,
            target_bits,
        )
        strength_var.set(
            f"Strength: {strength_percentage:.1f}% of the "
            f"{target_bits}-bit target ({entropy_bits:.1f} bits)"
        )
        strength_bar["value"] = strength_percentage
        report_var.set(
            password_audit_report(
                password,
                entropy_bits,
                estimate_type,
                target_bits,
            )
        )
        if should_offer_password_enhancement(password, entropy_bits):
            enhance_button.pack(anchor="w", pady=(10, 0))
        else:
            enhance_button.pack_forget()
        output_frame.pack(fill="x", anchor="w")

    def show_generated_password():
        memorable_options_frame.pack_forget()
        input_frame.pack_forget()
        password_var.set("")
        password = generate_password()
        generated_var.set(f"Generated password: {password}")
        show_audit_result(
            password,
            generated_password_entropy(),
            "passphrase generation choices",
            STRONG_PASSWORD_TARGET_ENTROPY_BITS,
        )

    def show_enhanced_password():
        memorable_options_frame.pack_forget()
        input_frame.pack_forget()
        password_var.set("")
        original_password = audited_password_var.get()
        original_entropy = estimate_password_entropy(original_password)
        target_bits = enhancement_target_bits(original_password)
        password = enhance_password(original_password)
        enhanced_entropy = estimate_password_entropy(password)

        if original_entropy:
            improvement = (
                (enhanced_entropy / original_entropy - 1) * 100
            )
            details = (
                f"Estimated entropy: {original_entropy:.1f} -> "
                f"{enhanced_entropy:.1f} bits (+{improvement:.0f}%)."
            )
        else:
            details = f"Estimated entropy: {enhanced_entropy:.1f} bits."
        generated_var.set(f"Enhanced password: {password}\n{details}")
        show_audit_result(
            password,
            enhanced_entropy,
            "enhanced character-set estimate",
            target_bits,
        )

    def show_memorable_options():
        input_frame.pack_forget()
        output_frame.pack_forget()
        password_var.set("")
        generated_var.set("")
        strength_var.set("")
        strength_bar["value"] = 0
        report_var.set("")
        memorable_options_frame.pack(fill="x", pady=(0, 12))

    def show_memorable_password(profile_name, replacement_count, symbol_alphabet):
        input_frame.pack_forget()
        password_var.set("")
        password = generate_memorable_password(
            replacement_count,
            symbol_alphabet,
        )
        generated_var.set(f"{profile_name}: {password}")
        show_audit_result(
            password,
            memorable_password_entropy(
                replacement_count,
                symbol_alphabet,
            ),
            f"{profile_name.lower()} generation choices",
            MEMORABLE_TARGET_ENTROPY_BITS,
        )

    def show_password_entry():
        memorable_options_frame.pack_forget()
        generated_var.set("")
        strength_var.set("")
        strength_bar["value"] = 0
        report_var.set("")
        output_frame.pack_forget()
        input_frame.pack(fill="x", pady=(0, 12))
        password_entry.focus_set()

    def audit_entered_password():
        password = password_var.get()
        entropy_bits = estimate_password_entropy(password)
        show_audit_result(
            password,
            entropy_bits,
            "character-set estimate",
            TARGET_ENTROPY_BITS,
        )

    ttk.Button(
        choices,
        text="Strongest password",
        command=show_generated_password,
    ).pack(side="left", expand=True, fill="x", padx=(0, 4))
    ttk.Button(
        choices,
        text="Memorable password",
        command=show_memorable_options,
    ).pack(side="left", expand=True, fill="x", padx=4)
    ttk.Button(
        choices,
        text="Enter my own",
        command=show_password_entry,
    ).pack(side="left", expand=True, fill="x", padx=(4, 0))
    ttk.Button(
        input_frame,
        text="Audit Password",
        command=audit_entered_password,
    ).pack(anchor="w")
    enhance_button = ttk.Button(
        output_frame,
        text="Enhance password (keep 75%; 80 bits / 30% stronger)",
        command=show_enhanced_password,
    )

    for profile_name, replacement_count, symbol_alphabet in MEMORABLE_PROFILES:
        ttk.Button(
            memorable_options_frame,
            text=profile_name,
            command=lambda name=profile_name, count=replacement_count, alphabet=symbol_alphabet: (
                show_memorable_password(name, count, alphabet)
            ),
        ).pack(fill="x", pady=2)

    root.mainloop()


if __name__ == "__main__":
    main()