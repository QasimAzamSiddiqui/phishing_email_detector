import re
from termcolor import colored

def load_keywords(filepath):
    with open(filepath, 'r') as file:
        return [line.strip().lower() for line in file.readlines() if line.strip()]

def load_email(filepath):
    with open(filepath, 'r', encoding='utf-8') as file:
        return file.read().lower()

def detect_phishing(email_text, keywords):
    matches = []
    for keyword in keywords:
        if re.search(rf'\b{re.escape(keyword)}\b', email_text):
            matches.append(keyword)
    return matches

def evaluate_risk(match_count):
    if match_count >= 6:
        return "HIGH"
    elif match_count >= 3:
        return "MEDIUM"
    else:
        return "LOW"

def main(email_file, keyword_file):
    print(colored("=== Phishing Email Detector ===", "blue", attrs=["bold"]))
    
    keywords = load_keywords(keyword_file)
    email = load_email(email_file)
    matches = detect_phishing(email, keywords)
    risk = evaluate_risk(len(matches))

    color_map = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "green"}
    print(colored(f"\nPhishing Risk Level: {risk}", color_map[risk], attrs=["bold"]))

    print("\nMatched Keywords:")
    if matches:
        for kw in matches:
            print(colored(f" - {kw}", "cyan"))
    else:
        print(colored(" - None detected", "green"))

if __name__ == "__main__":
    import sys
    if len(sys.argv) != 3:
        print("Usage: python detector.py <email_file> <keywords_file>")
    else:
        main(sys.argv[1], sys.argv[2])
