import re

def extract_features(url):
    features={}
    features["url_length"]=len(url)
    features["num_dots"]=url.count(".")
    features["num_hyphens"]=url.count("-")
    features["num_digits"]=sum(c.isdigit() for c in url)
    features["has_ip"]=1 if re.search(r'\d+\.\d+\.\d+\.\d+',url) else 0
    features["has_at"]=1 if "@" in url else 0
    suspicious_words=["login","verify","update","secure","account","bank","paypal","signin"]
    features["suspicious_words"]=sum(word in url.lower() for word in suspicious_words)
    return features