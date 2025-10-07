#!/usr/bin/env python3
"""
Test script to demonstrate the bug fixes
"""
import requests
import json
import time

BASE_URL = "http://localhost:5000"

def test_registration():
    print("Testing registration with validation...")
    
    # Test weak password
    response = requests.post(f"{BASE_URL}/register", json={
        "username": "testuser1",
        "password": "123",  # Weak password
        "email": "test@example.com"
    })
    print(f"Weak password test: {response.status_code} - {response.json()}")
    
    # Test invalid email
    response = requests.post(f"{BASE_URL}/register", json={
        "username": "testuser2",
        "password": "StrongPass123",
        "email": "invalid-email"  # Invalid email
    })
    print(f"Invalid email test: {response.status_code} - {response.json()}")
    
    # Test valid registration
    response = requests.post(f"{BASE_URL}/register", json={
        "username": "testuser3",
        "password": "StrongPass123",
        "email": "test@example.com"
    })
    print(f"Valid registration: {response.status_code} - {response.json()}")

def test_login():
    print("\nTesting login with rate limiting...")
    
    # Test successful login
    response = requests.post(f"{BASE_URL}/login", json={
        "username": "testuser3",
        "password": "StrongPass123"
    })
    print(f"Successful login: {response.status_code} - {response.json()}")
    
    # Test failed login attempts (rate limiting)
    print("Testing rate limiting with failed attempts...")
    for i in range(7):  # More than MAX_ATTEMPTS (5)
        response = requests.post(f"{BASE_URL}/login", json={
            "username": "testuser3",
            "password": "wrongpassword"
        })
        print(f"Attempt {i+1}: {response.status_code} - {response.json()}")

def test_user_listing():
    print("\nTesting user listing (fixed data structure)...")
    response = requests.get(f"{BASE_URL}/users")
    print(f"User listing: {response.status_code} - {response.json()}")

if __name__ == "__main__":
    print("Starting Flask app test...")
    print("Make sure to run 'python app.py' in another terminal first!")
    print("=" * 50)
    
    try:
        test_registration()
        test_login()
        test_user_listing()
    except requests.exceptions.ConnectionError:
        print("Error: Could not connect to Flask app. Make sure it's running on localhost:5000")
