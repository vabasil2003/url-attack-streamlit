import pandas as pd
import random

safe_domains = [
    "google.com", "facebook.com", "amazon.com", "github.com",
    "stackoverflow.com", "microsoft.com", "apple.com",
    "linkedin.com", "wikipedia.org", "netflix.com"
]

words = ["login", "secure", "verify", "bank", "update", "free", "gift", "alert"]

urls = []
labels = []

# SAFE URLs (some contain keywords too!)
for _ in range(1500):
    domain = random.choice(safe_domains)

    formats = [
        f"https://{domain}",
        f"http://{domain}/login",   # tricky safe
        f"https://{domain}/account",
        f"http://{domain}/update-info"
    ]

    urls.append(random.choice(formats))
    labels.append(0)

# MALICIOUS URLs (less obvious)
for _ in range(1500):
    domain = random.choice(safe_domains)
    word = random.choice(words)

    formats = [
        f"http://{domain}-{word}.com",
        f"http://{word}-{domain}.net",
        f"http://{domain}.{word}.xyz",
        f"http://secure-{domain}.xyz"
    ]

    urls.append(random.choice(formats))
    labels.append(1)

df = pd.DataFrame({
    "url": urls,
    "label": labels
})

df.to_csv("dataset.csv", index=False)

print("✅ Final realistic dataset created:", len(df))