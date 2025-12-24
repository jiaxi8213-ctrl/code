import requests
import json

BASE_URL = "http://127.0.0.1:5000"

def run_tests():
    print("Starting WAF Functional Tests...")

    # 1. GET request with parameters
    print("\n[1] GET request with parameters:")
    try:
        response = requests.get(f"{BASE_URL}/test", params={"query": "hello", "id": "123"})
        print(f"Status: {response.status_code}")
        print(f"Response: {response.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 2. POST request with JSON data
    print("\n[2] POST request with JSON data:")
    try:
        json_data = {"user": "admin", "action": "login", "payload": "test_data"}
        response = requests.post(f"{BASE_URL}/test", json=json_data)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 3. POST request with form data
    print("\n[3] POST request with form data:")
    try:
        form_data = {"username": "testuser", "password": "password123"}
        response = requests.post(f"{BASE_URL}/test", data=form_data)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.json()}")
    except Exception as e:
        print(f"Error: {e}")

    # 4. Request with custom Headers and Cookies
    print("\n[4] Request with custom Headers and Cookies:")
    try:
        custom_headers = {"X-Custom-Header": "WAF-Test", "User-Agent": "WAF-Tester/1.0"}
        custom_cookies = {"session_id": "abc-123-def-456"}
        response = requests.get(f"{BASE_URL}/test", headers=custom_headers, cookies=custom_cookies)
        print(f"Status: {response.status_code}")
        print(f"Response: {response.json()}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    print("Make sure the Flask app is running before executing these tests.")
    print("Example curl commands:")
    print(f"curl -X GET '{BASE_URL}/test?key=value'")
    print(f"curl -X POST -H 'Content-Type: application/json' -d '{{\"test\":\"json\"}}' {BASE_URL}/test")
    print(f"curl -X POST -d 'name=waf&type=form' {BASE_URL}/test")
    
    # Run the tests
    try:
        run_tests()
    except Exception as e:
        print(f"\nCould not connect to the server. Is it running at {BASE_URL}?")
        print(f"Error: {e}")
