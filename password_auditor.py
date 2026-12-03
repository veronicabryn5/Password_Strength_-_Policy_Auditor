import math
import queue
import secrets
import string
import threading
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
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
MEMORABLE_MIN_PASSWORD_LENGTH = 15
MEMORABLE_MAX_PASSWORD_LENGTH = 20
MEMORABLE_PASSWORD_LENGTHS = tuple(
    range(MEMORABLE_MIN_PASSWORD_LENGTH, MEMORABLE_MAX_PASSWORD_LENGTH + 1)
)
SAMPLE_ANALYSIS_COUNT = 1_000_000
MEMORABLE_MIN_WORD_LENGTH = 5
MEMORABLE_MAX_WORD_LENGTH = (
    MEMORABLE_MAX_PASSWORD_LENGTH - MEMORABLE_SYMBOL_COUNT
) // GENERATED_WORD_COUNT
MEMORABLE_MIN_WORD_PAIR_LENGTH = (
    MEMORABLE_MIN_PASSWORD_LENGTH - MEMORABLE_SYMBOL_COUNT
)
MEMORABLE_MAX_WORD_PAIR_LENGTH = (
    MEMORABLE_MAX_PASSWORD_LENGTH - MEMORABLE_SYMBOL_COUNT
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
    and MEMORABLE_MIN_WORD_PAIR_LENGTH
    <= len(first_word) + len(second_word)
    <= MEMORABLE_MAX_WORD_PAIR_LENGTH
)
MEMORABLE_MAX_AVAILABLE_WORD_PAIR_LENGTH = max(
    sum(map(len, pair))
    for pair in MEMORABLE_WORD_PAIRS
)
MEMORABLE_WORD_PAIRS_BY_LENGTH = {
    password_length: tuple(
        pair
        for pair in MEMORABLE_WORD_PAIRS
        if sum(map(len, pair))
        == min(
            password_length - MEMORABLE_SYMBOL_COUNT,
            MEMORABLE_MAX_AVAILABLE_WORD_PAIR_LENGTH,
        )
    )
    for password_length in MEMORABLE_PASSWORD_LENGTHS
}
_memorable_length_bag = []
_last_memorable_password_length = None


def take_next_non_repeating_length(length_bag, previous_length=None):
    if not length_bag:
        length_bag.extend(MEMORABLE_PASSWORD_LENGTHS)
        randomizer = secrets.SystemRandom()
        randomizer.shuffle(length_bag)
        if length_bag[-1] == previous_length:
            length_bag[0], length_bag[-1] = length_bag[-1], length_bag[0]
    return length_bag.pop()


def next_memorable_password_length():
    """Choose a shuffled length, avoiding repeats until every length was used."""
    global _last_memorable_password_length

    _last_memorable_password_length = take_next_non_repeating_length(
        _memorable_length_bag,
        _last_memorable_password_length,
    )
    return _last_memorable_password_length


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
    password_length=None,
):
    """Generate a memorable password at a selected or non-repeating random length."""
    randomizer = secrets.SystemRandom()
    if password_length is None:
        password_length = next_memorable_password_length()
    word_pairs = MEMORABLE_WORD_PAIRS_BY_LENGTH.get(password_length)
    if not word_pairs:
        raise ValueError(
            f"No memorable password word pairs are available for length "
            f"{password_length}."
        )
    words = list(randomizer.choice(word_pairs))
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
    padding_count = (
        password_length
        - sum(map(len, words))
        - MEMORABLE_SYMBOL_COUNT
    )
    for _ in range(padding_count):
        insertion_slots = [
            (word_index, position)
            for word_index, word in enumerate(words)
            for position in range(1, len(word) + 1)
        ]
        word_index, position = randomizer.choice(insertion_slots)
        word = words[word_index]
        words[word_index] = (
            word[:position]
            + randomizer.choice(string.ascii_lowercase)
            + word[position:]
        )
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
    password_length=None,
):
    """Estimate entropy from word, substitution-position, and symbol choices."""
    word_pairs = (
        MEMORABLE_WORD_PAIRS
        if password_length is None
        else MEMORABLE_WORD_PAIRS_BY_LENGTH.get(password_length, ())
    )
    if not word_pairs:
        raise ValueError(
            f"No memorable password word pairs are available for length "
            f"{password_length}."
        )

    pair_count = len(word_pairs)
    word_choice_entropy = math.log2(pair_count)
    substitution_position_entropy = 0.0
    padding_entropy = 0.0
    if password_length is not None:
        word_pair_length = sum(map(len, word_pairs[0]))
        padding_count = (
            password_length
            - word_pair_length
            - MEMORABLE_SYMBOL_COUNT
        )
        padding_entropy = padding_count * math.log2(len(string.ascii_lowercase))
        padding_entropy += sum(
            math.log2(word_pair_length + index)
            for index in range(padding_count)
        )

    for first_word, second_word in word_pairs:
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
    return (
        word_choice_entropy
        + substitution_position_entropy
        + symbol_entropy
        + padding_entropy
    )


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


def enhance_password(password, randomizer=None):
    """Keep the original password, optionally replace one character, and add at most two."""
    if randomizer is None:
        randomizer = secrets.SystemRandom()
    enhanced = list(password)
    target_bits = enhancement_target_bits(password)
    character_classes = (
        string.ascii_uppercase,
        string.digits,
        string.ascii_lowercase,
        string.punctuation,
    )

    def missing_classes(characters):
        return [
            character_class
            for character_class in character_classes
            if not any(char in character_class for char in characters)
        ]

    missing = missing_classes(enhanced)
    if len(missing) > 2:
        class_counts = [
            sum(char in character_class for char in enhanced)
            for character_class in character_classes
        ]
        replaceable_positions = [
            index
            for index, char in enumerate(enhanced)
            if any(
                char in character_class and count > 1
                for character_class, count in zip(character_classes, class_counts)
            )
        ]
        if replaceable_positions:
            position = randomizer.choice(replaceable_positions)
            enhanced[position] = randomizer.choice(missing[0])

    added_count = 0
    while (
        added_count < 2
        and estimate_password_entropy("".join(enhanced)) < target_bits
    ):
        missing = missing_classes(enhanced)
        character_class = missing[0] if missing else GENERATED_CHARACTERS
        character = randomizer.choice(character_class)
        position = randomizer.randrange(len(enhanced) + 1)
        enhanced.insert(position, character)
        added_count += 1

    return "".join(enhanced)


def enhancement_target_bits(password):
    return max(
        TARGET_ENTROPY_BITS,
        math.ceil(estimate_password_entropy(password) * ENHANCEMENT_FACTOR),
    )


def entropy_strength_percentage(entropy_bits, target_bits=TARGET_ENTROPY_BITS):
    return min(entropy_bits / target_bits * 100, 100)


def should_offer_password_enhancement(password, entropy_bits):
    return bool(password) and entropy_bits < TARGET_ENTROPY_BITS


def password_policy_checks(password, entropy_bits, target_bits=TARGET_ENTROPY_BITS):
    return {
        "Length": len(password) >= MIN_PASSWORD_LENGTH,
        "Uppercase": any(char.isupper() for char in password),
        "Lowercase": any(char.islower() for char in password),
        "Number": any(char.isdigit() for char in password),
        "Strength target": entropy_bits >= target_bits,
    }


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

    checks = password_policy_checks(password, entropy_bits, target_bits)
    if checks["Length"]:
        report.append("PASS: Length requirement met")
    else:
        report.append("FAIL: Password must be at least 12 characters")

    if checks["Uppercase"]:
        report.append("PASS: Contains uppercase letter")
    else:
        report.append("FAIL: Missing uppercase letter")

    if checks["Lowercase"]:
        report.append("PASS: Contains lowercase letter")
    else:
        report.append("FAIL: Missing lowercase letter")

    if checks["Number"]:
        report.append("PASS: Contains number")
    else:
        report.append("FAIL: Missing number")

    if checks["Strength target"]:
        report.append(
            f"PASS: Strength requirement met "
            f"({target_bits}-bit entropy target)"
        )
    else:
        report.append(f"FAIL: Strength below target ({target_bits} bits)")
    return "\n".join(report)


def analyze_generated_password_samples(
    sample_count=SAMPLE_ANALYSIS_COUNT,
    progress_callback=None,
    cancellation_event=None,
):
    if sample_count < 1:
        raise ValueError("Sample count must be at least one.")

    profiles = [
        ("Strongest password", STRONG_PASSWORD_TARGET_ENTROPY_BITS, None, None),
        *(
            (name, MEMORABLE_TARGET_ENTROPY_BITS, replacements, symbols)
            for name, replacements, symbols in MEMORABLE_PROFILES
        ),
    ]
    results = {
        name: {
            "name": name,
            "target_bits": target_bits,
            "entropy_total": 0.0,
            "minimum_entropy_bits": None,
            "maximum_entropy_bits": 0.0,
            "check_pass_counts": {
                check_name: 0
                for check_name in (
                    "Length",
                    "Uppercase",
                    "Lowercase",
                    "Number",
                    "Strength target",
                )
            },
        }
        for name, target_bits, _, _ in profiles
    }

    def record_sample(name, password, entropy_bits):
        result = results[name]
        result["entropy_total"] += entropy_bits
        if result["minimum_entropy_bits"] is None:
            result["minimum_entropy_bits"] = entropy_bits
        else:
            result["minimum_entropy_bits"] = min(
                result["minimum_entropy_bits"],
                entropy_bits,
            )
        result["maximum_entropy_bits"] = max(
            result["maximum_entropy_bits"],
            entropy_bits,
        )
        checks = password_policy_checks(
            password,
            entropy_bits,
            result["target_bits"],
        )
        for check_name, passed in checks.items():
            result["check_pass_counts"][check_name] += passed

    strong_entropy = generated_password_entropy()
    memorable_entropy_cache = {}
    length_bags = {
        name: []
        for name, _, replacements, _ in profiles
        if replacements is not None
    }
    previous_lengths = dict.fromkeys(length_bags)

    for sample_index in range(sample_count):
        if cancellation_event is not None and cancellation_event.is_set():
            raise InterruptedError("Local sample analysis was cancelled.")

        password = generate_password()
        record_sample("Strongest password", password, strong_entropy)

        for name, _, replacement_count, symbol_alphabet in profiles[1:]:
            password_length = take_next_non_repeating_length(
                length_bags[name],
                previous_lengths[name],
            )
            previous_lengths[name] = password_length
            password = generate_memorable_password(
                replacement_count,
                symbol_alphabet,
                password_length,
            )
            entropy_key = (
                replacement_count,
                symbol_alphabet,
                password_length,
            )
            if entropy_key not in memorable_entropy_cache:
                memorable_entropy_cache[entropy_key] = memorable_password_entropy(
                    replacement_count,
                    symbol_alphabet,
                    password_length,
                )
            record_sample(
                name,
                password,
                memorable_entropy_cache[entropy_key],
            )

        completed_samples = sample_index + 1
        if (
            progress_callback is not None
            and (
                completed_samples % 10_000 == 0
                or completed_samples == sample_count
            )
        ):
            progress_callback(completed_samples)

    for result in results.values():
        average_entropy = result.pop("entropy_total") / sample_count
        result["average_entropy_bits"] = min(
            max(average_entropy, result["minimum_entropy_bits"]),
            result["maximum_entropy_bits"],
        )
        result["sample_count"] = sample_count
        result["check_pass_rates"] = {
            check_name: passed_count / sample_count * 100
            for check_name, passed_count in result.pop(
                "check_pass_counts"
            ).items()
        }
    return list(results.values())


def generate_synthetic_weak_password(randomizer):
    letters = "".join(
        randomizer.choice(string.ascii_lowercase)
        for _ in range(randomizer.randint(6, 10))
    )
    digit_count = randomizer.randint(0, 2)
    digits = "".join(
        randomizer.choice(string.digits)
        for _ in range(digit_count)
    )
    return letters + digits


def analyze_synthetic_password_enhancements(
    sample_count=SAMPLE_ANALYSIS_COUNT,
    progress_callback=None,
    cancellation_event=None,
):
    if sample_count < 1:
        raise ValueError("Sample count must be at least one.")

    randomizer = secrets.SystemRandom()
    original_entropy_total = 0.0
    enhanced_entropy_total = 0.0
    improvement_percentage_total = 0.0
    added_character_total = 0
    original_entropy_minimum = None
    original_entropy_maximum = 0.0
    enhanced_entropy_minimum = None
    enhanced_entropy_maximum = 0.0
    target_reached_count = 0
    enhanced_check_pass_counts = {
        check_name: 0
        for check_name in (
            "Length",
            "Uppercase",
            "Lowercase",
            "Number",
            "Strength target",
        )
    }

    for sample_index in range(sample_count):
        if cancellation_event is not None and cancellation_event.is_set():
            raise InterruptedError("Synthetic password analysis was cancelled.")

        original_password = generate_synthetic_weak_password(randomizer)
        original_entropy = estimate_password_entropy(original_password)
        enhanced_password = enhance_password(original_password, randomizer)
        enhanced_entropy = estimate_password_entropy(enhanced_password)
        original_entropy_total += original_entropy
        enhanced_entropy_total += enhanced_entropy
        improvement_percentage_total += (
            (enhanced_entropy / original_entropy - 1) * 100
        )
        added_character_total += len(enhanced_password) - len(original_password)

        if original_entropy_minimum is None:
            original_entropy_minimum = original_entropy
            enhanced_entropy_minimum = enhanced_entropy
        else:
            original_entropy_minimum = min(
                original_entropy_minimum,
                original_entropy,
            )
            enhanced_entropy_minimum = min(
                enhanced_entropy_minimum,
                enhanced_entropy,
            )
        original_entropy_maximum = max(
            original_entropy_maximum,
            original_entropy,
        )
        enhanced_entropy_maximum = max(
            enhanced_entropy_maximum,
            enhanced_entropy,
        )

        if enhanced_entropy >= TARGET_ENTROPY_BITS:
            target_reached_count += 1
        checks = password_policy_checks(
            enhanced_password,
            enhanced_entropy,
            TARGET_ENTROPY_BITS,
        )
        for check_name, passed in checks.items():
            enhanced_check_pass_counts[check_name] += passed

        completed_samples = sample_index + 1
        if (
            progress_callback is not None
            and (
                completed_samples % 10_000 == 0
                or completed_samples == sample_count
            )
        ):
            progress_callback(completed_samples)

    return {
        "sample_count": sample_count,
        "target_bits": TARGET_ENTROPY_BITS,
        "average_original_entropy_bits": (
            original_entropy_total / sample_count
        ),
        "average_enhanced_entropy_bits": (
            enhanced_entropy_total / sample_count
        ),
        "average_improvement_bits": (
            enhanced_entropy_total - original_entropy_total
        ) / sample_count,
        "average_improvement_percentage": (
            improvement_percentage_total / sample_count
        ),
        "original_entropy_range": (
            original_entropy_minimum,
            original_entropy_maximum,
        ),
        "enhanced_entropy_range": (
            enhanced_entropy_minimum,
            enhanced_entropy_maximum,
        ),
        "average_added_characters": added_character_total / sample_count,
        "target_reached_percentage": (
            target_reached_count / sample_count * 100
        ),
        "enhanced_policy_pass_rates": {
            check_name: pass_count / sample_count * 100
            for check_name, pass_count in enhanced_check_pass_counts.items()
        },
    }


def draw_sample_strength_chart(chart_content, chart_canvas, results):
    maximum_entropy = max(
        result["average_entropy_bits"]
        for result in results
    )
    axis_maximum = max(20, math.ceil(maximum_entropy / 20) * 20)
    left, right, top, bottom = 65, 830, 35, 245
    chart_canvas.create_text(
        (left + right) / 2,
        14,
        text="Average estimated entropy (bits)",
    )
    for tick in range(5):
        entropy_tick = axis_maximum * tick / 4
        y = bottom - entropy_tick / axis_maximum * (bottom - top)
        chart_canvas.create_line(
            left,
            y,
            right,
            y,
            fill="#d9d9d9",
        )
        chart_canvas.create_text(
            left - 12,
            y,
            text=f"{entropy_tick:.0f}",
            anchor="e",
        )

    labels = {
        "Strongest password": "Strongest\npassword",
        "More memorable (1 digit)": "More memorable\n(1 digit)",
        "Balanced (2 digits)": "Balanced\n(2 digits)",
        "Less memorable (3 digits)": "Less memorable\n(3 digits)",
    }
    slot_width = (right - left) / len(results)
    colors = ("#386cb0", "#7fc97f", "#fdc086", "#beaed4")
    for index, result in enumerate(results):
        center_x = left + slot_width * (index + 0.5)
        bar_top = (
            bottom
            - result["average_entropy_bits"]
            / axis_maximum
            * (bottom - top)
        )
        chart_canvas.create_rectangle(
            center_x - 42,
            bar_top,
            center_x + 42,
            bottom,
            fill=colors[index],
            outline="",
        )
        chart_canvas.create_text(
            center_x,
            bar_top - 12,
            text=f"{result['average_entropy_bits']:.1f}",
            font=("TkDefaultFont", 9, "bold"),
        )
        chart_canvas.create_text(
            center_x,
            bottom + 24,
            text=labels[result["name"]],
            justify="center",
        )
        chart_canvas.create_text(
            center_x,
            bottom + 58,
            text=f"Target: {result['target_bits']} bits",
        )

    for result in results:
        rates = result["check_pass_rates"]
        summary = (
            f"{result['name']}: average {result['average_entropy_bits']:.1f} bits "
            f"(range {result['minimum_entropy_bits']:.1f}-"
            f"{result['maximum_entropy_bits']:.1f}); "
            f"{rates['Strength target']:.1f}% met the "
            f"{result['target_bits']}-bit target; policy checks passed - "
            f"length {rates['Length']:.1f}%, uppercase "
            f"{rates['Uppercase']:.1f}%, lowercase {rates['Lowercase']:.1f}%, "
            f"number {rates['Number']:.1f}%."
        )
        ttk.Label(
            chart_content,
            text=summary,
            wraplength=850,
            justify="left",
        ).pack(anchor="w", pady=2)


def draw_synthetic_enhancement_chart(chart_content, chart_canvas, result):
    original_entropy = result["average_original_entropy_bits"]
    enhanced_entropy = result["average_enhanced_entropy_bits"]
    axis_maximum = max(20, math.ceil(max(original_entropy, enhanced_entropy) / 20) * 20)
    left, right, top, bottom = 85, 815, 35, 245
    chart_canvas.create_text(
        (left + right) / 2,
        14,
        text="Mean estimated entropy (bits)",
    )
    for tick in range(5):
        entropy_tick = axis_maximum * tick / 4
        y = bottom - entropy_tick / axis_maximum * (bottom - top)
        chart_canvas.create_line(left, y, right, y, fill="#d9d9d9")
        chart_canvas.create_text(
            left - 12,
            y,
            text=f"{entropy_tick:.0f}",
            anchor="e",
        )

    bars = (
        ("Before enhancement", original_entropy, "#fdc086", 300),
        ("After enhancement", enhanced_entropy, "#7fc97f", 600),
    )
    for label, entropy, color, center_x in bars:
        bar_top = bottom - entropy / axis_maximum * (bottom - top)
        chart_canvas.create_rectangle(
            center_x - 70,
            bar_top,
            center_x + 70,
            bottom,
            fill=color,
            outline="",
        )
        chart_canvas.create_text(
            center_x,
            bar_top - 12,
            text=f"{entropy:.1f}",
            font=("TkDefaultFont", 10, "bold"),
        )
        chart_canvas.create_text(
            center_x,
            bottom + 24,
            text=label,
        )

    original_minimum, original_maximum = result["original_entropy_range"]
    enhanced_minimum, enhanced_maximum = result["enhanced_entropy_range"]
    rates = result["enhanced_policy_pass_rates"]
    summary = (
        f"Synthetic samples: {result['sample_count']:,}. Average increase: "
        f"{result['average_improvement_bits']:.1f} bits "
        f"({result['average_improvement_percentage']:.1f}%). "
        f"Original range: {original_minimum:.1f}-{original_maximum:.1f} bits; "
        f"enhanced range: {enhanced_minimum:.1f}-{enhanced_maximum:.1f} bits. "
        f"Average characters added: {result['average_added_characters']:.2f}. "
        f"{result['target_reached_percentage']:.1f}% reached the "
        f"{result['target_bits']}-bit target."
    )
    ttk.Label(
        chart_content,
        text=summary,
        wraplength=850,
        justify="left",
    ).pack(anchor="w", pady=2)
    check_summary = (
        "Enhanced policy checks passed: "
        f"length {rates['Length']:.1f}%, uppercase {rates['Uppercase']:.1f}%, "
        f"lowercase {rates['Lowercase']:.1f}%, number {rates['Number']:.1f}%, "
        f"strength target {rates['Strength target']:.1f}%."
    )
    ttk.Label(
        chart_content,
        text=check_summary,
        wraplength=850,
        justify="left",
    ).pack(anchor="w", pady=2)


def main():
    root = tk.Tk()
    root.title("Password Auditor")
    root.geometry("560x480")
    root.minsize(480, 420)
    active_sample_cancel_event = None

    def close_main_window():
        if active_sample_cancel_event is not None:
            active_sample_cancel_event.set()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close_main_window)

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
        text=(
            "Lengths vary from 15 to 20 characters without repeating until all "
            "six lengths have been used."
        ),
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
        if enhanced_entropy < TARGET_ENTROPY_BITS:
            details += " Still below 80 bits; you can enhance it again."
        generated_var.set(f"Enhanced password: {password}\n{details}")
        show_audit_result(
            password,
            enhanced_entropy,
            "enhanced character-set estimate",
            TARGET_ENTROPY_BITS,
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
        password_length = len(password)
        generated_var.set(f"{profile_name}: {password}")
        show_audit_result(
            password,
            memorable_password_entropy(
                replacement_count,
                symbol_alphabet,
                password_length,
            ),
            f"{profile_name.lower()} generation choices",
            MEMORABLE_TARGET_ENTROPY_BITS,
        )

    def show_sample_chart():
        nonlocal active_sample_cancel_event

        chart_window = tk.Toplevel(root)
        chart_window.title("Local Sample Strength")
        chart_window.geometry("900x650")
        chart_window.minsize(900, 600)
        cancellation_event = threading.Event()
        active_sample_cancel_event = cancellation_event
        progress_updates = queue.Queue()
        executor = ThreadPoolExecutor(max_workers=1)
        analysis_future = executor.submit(
            analyze_generated_password_samples,
            SAMPLE_ANALYSIS_COUNT,
            progress_updates.put,
            cancellation_event,
        )
        analysis_future.add_done_callback(
            lambda _: executor.shutdown(wait=False)
        )
        chart_open = True

        chart_content = ttk.Frame(chart_window, padding=16)
        chart_content.pack(fill="both", expand=True)
        ttk.Label(
            chart_content,
            text=(
                f"Strength across {SAMPLE_ANALYSIS_COUNT:,} generated samples "
                "per option"
            ),
            font=("TkDefaultFont", 14, "bold"),
        ).pack(anchor="w", pady=(0, 6))
        ttk.Label(
            chart_content,
            text=(
                "Bars show mean estimated generation entropy. This is not a breach "
                "check; no passwords are sent to any website. This may take a while; "
                "closing this window cancels the analysis."
            ),
            wraplength=850,
        ).pack(anchor="w", pady=(0, 8))
        status_label = ttk.Label(
            chart_content,
            text=f"Generated 0 of {SAMPLE_ANALYSIS_COUNT:,} samples per option.",
        )
        status_label.pack(anchor="w")
        progress_bar = ttk.Progressbar(
            chart_content,
            maximum=SAMPLE_ANALYSIS_COUNT,
            mode="determinate",
        )
        progress_bar.pack(fill="x", pady=(4, 8))
        chart_canvas = tk.Canvas(
            chart_content,
            width=850,
            height=340,
            background="white",
            highlightthickness=1,
        )
        chart_canvas.pack(fill="x", pady=(8, 12))

        def close_chart_window():
            nonlocal chart_open
            chart_open = False
            cancellation_event.set()
            chart_window.destroy()

        chart_window.protocol("WM_DELETE_WINDOW", close_chart_window)

        def poll_analysis():
            nonlocal active_sample_cancel_event

            if chart_open:
                latest_count = None
                while True:
                    try:
                        latest_count = progress_updates.get_nowait()
                    except queue.Empty:
                        break
                if latest_count is not None:
                    progress_bar["value"] = latest_count
                    status_label.configure(
                        text=(
                            f"Generated {latest_count:,} of "
                            f"{SAMPLE_ANALYSIS_COUNT:,} samples per option."
                        )
                    )

            if analysis_future.done():
                if active_sample_cancel_event is cancellation_event:
                    active_sample_cancel_event = None
                sample_chart_button.configure(state="normal")
                if chart_open:
                    error = analysis_future.exception()
                    if isinstance(error, InterruptedError):
                        status_label.configure(text="Analysis cancelled.")
                    elif error is not None:
                        status_label.configure(text=f"Analysis failed: {error}")
                    else:
                        status_label.destroy()
                        progress_bar.destroy()
                        draw_sample_strength_chart(
                            chart_content,
                            chart_canvas,
                            analysis_future.result(),
                        )
                return

            root.after(100, poll_analysis)

        sample_chart_button.configure(state="disabled")
        enhancement_analysis_button.configure(state="disabled")
        root.after(100, poll_analysis)

    def show_synthetic_enhancement_analysis():
        nonlocal active_sample_cancel_event

        analysis_window = tk.Toplevel(root)
        analysis_window.title("Synthetic Password Enhancement Analysis")
        analysis_window.geometry("900x600")
        analysis_window.minsize(900, 550)
        cancellation_event = threading.Event()
        active_sample_cancel_event = cancellation_event
        progress_updates = queue.Queue()
        executor = ThreadPoolExecutor(max_workers=1)
        analysis_future = executor.submit(
            analyze_synthetic_password_enhancements,
            SAMPLE_ANALYSIS_COUNT,
            progress_updates.put,
            cancellation_event,
        )
        analysis_future.add_done_callback(
            lambda _: executor.shutdown(wait=False)
        )
        window_open = True

        analysis_content = ttk.Frame(analysis_window, padding=16)
        analysis_content.pack(fill="both", expand=True)
        ttk.Label(
            analysis_content,
            text="Enhancement impact on synthetic weak passwords",
            font=("TkDefaultFont", 14, "bold"),
        ).pack(anchor="w", pady=(0, 6))
        ttk.Label(
            analysis_content,
            text=(
                f"Runs the existing enhancement on {SAMPLE_ANALYSIS_COUNT:,} "
                "locally generated lowercase strings with optional digit suffixes. "
                "No breach corpus or website is used, and individual samples are "
                "not displayed."
            ),
            wraplength=850,
        ).pack(anchor="w", pady=(0, 8))
        status_label = ttk.Label(
            analysis_content,
            text=f"Analyzed 0 of {SAMPLE_ANALYSIS_COUNT:,} synthetic inputs.",
        )
        status_label.pack(anchor="w")
        progress_bar = ttk.Progressbar(
            analysis_content,
            maximum=SAMPLE_ANALYSIS_COUNT,
            mode="determinate",
        )
        progress_bar.pack(fill="x", pady=(4, 8))
        chart_canvas = tk.Canvas(
            analysis_content,
            width=850,
            height=330,
            background="white",
            highlightthickness=1,
        )
        chart_canvas.pack(fill="x", pady=(8, 12))

        def close_analysis_window():
            nonlocal window_open
            window_open = False
            cancellation_event.set()
            analysis_window.destroy()

        analysis_window.protocol("WM_DELETE_WINDOW", close_analysis_window)

        def poll_analysis():
            nonlocal active_sample_cancel_event

            if window_open:
                latest_count = None
                while True:
                    try:
                        latest_count = progress_updates.get_nowait()
                    except queue.Empty:
                        break
                if latest_count is not None:
                    progress_bar["value"] = latest_count
                    status_label.configure(
                        text=(
                            f"Analyzed {latest_count:,} of "
                            f"{SAMPLE_ANALYSIS_COUNT:,} synthetic inputs."
                        )
                    )

            if analysis_future.done():
                if active_sample_cancel_event is cancellation_event:
                    active_sample_cancel_event = None
                sample_chart_button.configure(state="normal")
                enhancement_analysis_button.configure(state="normal")
                if window_open:
                    error = analysis_future.exception()
                    if isinstance(error, InterruptedError):
                        status_label.configure(text="Analysis cancelled.")
                    elif error is not None:
                        status_label.configure(text=f"Analysis failed: {error}")
                    else:
                        status_label.destroy()
                        progress_bar.destroy()
                        draw_synthetic_enhancement_chart(
                            analysis_content,
                            chart_canvas,
                            analysis_future.result(),
                        )
                return

            root.after(100, poll_analysis)

        sample_chart_button.configure(state="disabled")
        enhancement_analysis_button.configure(state="disabled")
        root.after(100, poll_analysis)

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
    sample_chart_button = ttk.Button(
        content,
        text=f"Chart {SAMPLE_ANALYSIS_COUNT:,} samples per generated option",
        command=show_sample_chart,
    )
    sample_chart_button.pack(fill="x", pady=(0, 12))
    enhancement_analysis_button = ttk.Button(
        content,
        text=f"Analyze {SAMPLE_ANALYSIS_COUNT:,} synthetic weak passwords",
        command=show_synthetic_enhancement_analysis,
    )
    enhancement_analysis_button.pack(fill="x", pady=(0, 12))
    ttk.Button(
        input_frame,
        text="Audit Password",
        command=audit_entered_password,
    ).pack(anchor="w")
    enhance_button = ttk.Button(
        output_frame,
        text="Enhance password (max 2 added characters)",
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