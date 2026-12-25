# PhishGuard-AI

A phishing URL detector that combines a machine-learning classifier with rule-based checks. Paste a URL into the Streamlit app and get a verdict (Safe, No Red Flags Found, Unverified or Phishing) with the reasons behind it.

Built during Summer Industrial Training in Artificial Intelligence & Cyber Security at C-DAC Mohali.

## Demo

| Home | Safe URL | Phishing URL |
|---|---|---|
| ![Home](images/home_page.jpeg) | ![Safe](images/safe_prediction.jpeg) | ![Phishing](images/phishing_prediction.jpeg) |

## How it works

1. **Features.** Each URL is turned into 5,000 TF-IDF text features plus 7 structural features (URL length, number of dots, hyphens and digits, IP address present, `@` present, count of suspicious keywords). The structural features are scaled with `MinMaxScaler`.
2. **ML model.** Before prediction the URL is cleaned: lowercased, with the scheme (`http://`, `https://`) and a leading `www.` removed. The training notebook uses the same cleaning step, so a retrain keeps the same behavior. Cleaning removes a shortcut: without it the model is biased, because only 8% of benign URLs in the dataset have a scheme but almost all malicious URLs do. A Logistic Regression model then predicts one of four classes: benign, phishing, defacement or malware. The app uses its predicted probabilities.
3. **Rule layer.** The hostname is checked against a trusted-domain list (exact match or subdomain, not a substring match). The list includes the official domains of each brand (for example `paypal.com`, `netflix.com`, `amazon.in`, `sbi.co.in`) and well-known safe project and organisation sites (for example `python.org`, `mozilla.org`, `w3.org`, `gnu.org`, `apache.org`, `ubuntu.com`, `ietf.org`, `bbc.co.uk`). These sites are on the list because the public training data labels many of their URLs as phishing by mistake, and the bag-of-words model treats words like "python" or "mozilla" as phishing hints. The verified list keeps them safe without touching the model or the phishing rules. Red flags such as an IP address as host, `@` in the URL, punycode, suspicious TLDs, URL shorteners, too many subdomains or hyphens, and a brand name on an unofficial domain are collected. Strong flags (IP host, `@`, punycode, suspicious TLD, shortener, unofficial brand) give a phishing verdict on their own. Email addresses are rejected with a clear message.
4. **Verdict.** The rules and the ML probability are combined into one of four results, and the red flags found are listed in the app:
   - **Safe website:** the domain is on the trusted list and no red flag is found.
   - **Phishing / malicious:** the URL has a red flag and either a strong flag, two or more flags, or a benign probability below 30%.
   - **No red flags found (not verified):** the domain is not on the trusted list, no red flag is found and the model gives a benign probability of at least 65%. The app shows a caution card with the benign probability and says this does not prove the site is safe. For example, `example.com` has no red flag and gets about 67% benign probability, so it shows this caution result, not a safe result.
   - **Unverified:** any other case. The app shows a caution message and the benign probability.

## Dataset

[Malicious URLs dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (`malicious_phish.csv`): 651,191 URLs.

| Class | URLs |
|---|---|
| benign | 428,103 |
| defacement | 96,457 |
| phishing | 94,111 |
| malware | 32,520 |

## Results

These results come from the current pipeline: URLs are cleaned (scheme and leading `www.` removed) before feature extraction and TF-IDF. 80/20 train-test split (130,239 test URLs), 4-class accuracy:

| Model | Accuracy |
|---|---|
| Logistic Regression | 88.43% |
| Multinomial Naive Bayes | 85.50% |
| Decision Tree (max depth 20) | 83.98% |

Cleaning removes the scheme from the input. The model cannot use `http://` or `https://` as a hint any more, so this accuracy is lower than a model that sees raw URLs. That raw-URL score does not apply after this cleaning step.

Always predicting "benign" would score about 65.9% on this test set, so accuracy alone flatters the models. Per-class results for Logistic Regression:

| Class | Precision | Recall | F1 |
|---|---|---|---|
| benign | 0.88 | 0.96 | 0.92 |
| defacement | 0.94 | 0.91 | 0.92 |
| malware | 0.98 | 0.92 | 0.95 |
| phishing | 0.77 | 0.48 | 0.59 |

Phishing is the hardest class: the model alone finds fewer than half of the phishing URLs. This is why the app adds a rule layer that gives strong red flags a phishing verdict on their own, and an "Unverified" verdict instead of trusting the model blindly.

## Tech stack

Python, Pandas, NumPy, Scikit-learn (TF-IDF, Logistic Regression, Naive Bayes, Decision Tree), SciPy, Joblib, Matplotlib, Streamlit.

## Run locally

```bash
git clone https://github.com/devanshi140/PhishGuard-AI.git
cd PhishGuard-AI
pip install -r requirements.txt
streamlit run app/app.py
```

The app loads the saved artifacts from `models/`. These artifacts come from `notebooks/Model_Training.ipynb`. The notebook reads `dataset/malicious_phish.csv`, cleans the URLs with the same `normalize_url` function as the app, and saves the artifacts to `models/`. Run the notebook again to retrain them.

## Project structure

```text
PhishGuard-AI
├── app            # Streamlit app and feature extraction
├── dataset        # malicious_phish.csv
├── images         # screenshots
├── models         # saved model, vectorizer, label encoder, scaler
├── notebooks      # training and evaluation notebook
├── presentation   # project slides
├── report         # project report (PDF)
├── README.md
└── requirements.txt
```

## Limitations

- It looks only at the URL text. It does not check page content, domain age, WHOIS or SSL details.
- The trusted-domain list is hand-written. A safe site that is not on the list is judged by the model and the rules only, so it can still return "No Red Flags Found" or "Unverified".
- The public training labels are noisy, and the model learns from URL words, not from the real owner of the domain. Words like "mozilla" or "python" often appear in phishing URLs, so the model can score a safe site low. Well-known safe sites are covered by the trusted-domain list, but other safe sites not on the list can still score low.
- The ML model alone has a phishing recall of 48% after URL cleaning. The rule layer carries much of the detection, so the tool is a helper and not a replacement for careful checking.

## Future work

Class-imbalance handling (SMOTE, class weights), domain and WHOIS features, a browser extension, and regular retraining on fresh URLs.
