import requests, termcolor, time
from urllib.parse import urlparse



security_headers = {
        "Content-Security-Policy": "Missing",
        "Strict-Transport-Security": "Missing",
        "X-Content-Type-Options": "Missing",
        "X-Frame-Options": "Missing",
        "Referrer-Policy": "Missing",
        "Permissions-Policy": "Missing"}



def check_url(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed_url = urlparse(url)

    if not parsed_url.netloc:
        print(termcolor.colored("[-] Invalid URL", "red"))
        return None

    try:
        start_time = time.time() 
        response = requests.get(url, timeout=10)
        end_time = time.time()
        response_time = end_time - start_time
        return response, response_time

    except requests.exceptions.Timeout:
        print(termcolor.colored("[-] Request timed out", "red"))

    except requests.exceptions.ConnectionError:
        print(termcolor.colored("[-] Connection failed", "red"))

    except requests.exceptions.RequestException as e:
        print(termcolor.colored(f"[-] Request error: {e}", "red"))

    return None


            
def scan_headers(headers):
    results ={}
    for header in security_headers:
        if header in headers:
            results[header] = headers[header]

        else:
            results[header] = None
    return results


def calculate_score(results):
    score = 0
    for  value in results.values():
        if value is not None:
            score += 1
    return score


def print_results(results):
    for header, value in results.items():
        if value is not None:
            print(termcolor.colored(f"[+] {header} is present", "green"))
            print(f"    Value: {value}")
        else:
            print(termcolor.colored(f"[-] {header} is missing", "red"))
            
            
            
def main():
    url = input("Enter the URL to check: ")

    result = check_url(url)

    if result is None:
        return

    response, response_time = result

    print(f"\nResponse Time: {response_time:.2f} seconds")

    results = scan_headers(response.headers)

    score = calculate_score(results)

    print_results(results)

    print(f"\nSecurity Headers Score: {score}/{len(security_headers)}")


if __name__ == "__main__":
    main()

