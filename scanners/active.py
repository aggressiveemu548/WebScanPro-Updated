import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

def run_active_scan(url):
    results = {
        "url": url,
        "forms": [],
        "links": [],
        "vulnerabilities": []
    }

    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, "html.parser")

        # ------------------
        # 1. FIND ALL LINKS
        # ------------------
        links = set()
        for a in soup.find_all("a", href=True):
            full_url = urljoin(url, a["href"])
            links.add(full_url)

        results["links"] = list(links)

        # ------------------
        # 2. FIND ALL FORMS
        # ------------------
        forms = soup.find_all("form")
        for form in forms:
            form_info = {
                "action": form.get("action"),
                "method": form.get("method", "get").lower(),
                "inputs": []
            }

            for inp in form.find_all(["input", "textarea", "select"]):
                form_info["inputs"].append({
                    "name": inp.get("name"),
                    "type": inp.get("type"),
                    "placeholder": inp.get("placeholder")
                })

            results["forms"].append(form_info)

        # ------------------
        # 3. SIMPLE XSS TEST
        # ------------------
        test_payload = "<script>alert(1)</script>"

        for form in forms:
            action = form.get("action")
            target = urljoin(url, action)

            data = {}
            for inp in form.find_all("input"):
                if inp.get("name"):
                    data[inp.get("name")] = test_payload

            try:
                if form.get("method", "get").lower() == "post":
                    r = requests.post(target, data=data, timeout=10)
                else:
                    r = requests.get(target, params=data, timeout=10)

                if test_payload in r.text:
                    results["vulnerabilities"].append({
                        "type": "xss",
                        "location": target,
                        "payload": test_payload
                    })

            except:
                pass

    except Exception as e:
        results["error"] = str(e)

    return results
