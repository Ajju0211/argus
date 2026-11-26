"""Playwright headless script to capture pre-flight scope authorization screen for nginx 127.0.0.1:8084."""

import os
import sys
import time
from playwright.sync_api import sync_playwright

def main():
    screenshot_path = os.path.abspath("screenshot_preflight_nginx.png")
    
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="chrome", headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 1000})
        page = context.new_page()
        
        page.on("console", lambda msg: print(f"[BROWSER CONSOLE] {msg.type}: {msg.text}"))
        page.on("requestfailed", lambda req: print(f"[REQ FAILED] {req.method} {req.url} {req.failure}"))
        page.on("response", lambda resp: print(f"[HTTP {resp.status}] {resp.url}") if resp.status >= 400 else None)
        page.goto("http://localhost:3000/new", wait_until="networkidle")
        time.sleep(1)
        
        # 1. Fill in Target
        target_input = page.locator("input[placeholder*='192.168.100.5']")
        target_input.click()
        target_input.fill("")
        target_input.fill("http://127.0.0.1:8084")
        
        # 2. Fill in Ports
        ports_input = page.locator("input[placeholder*='auto-derived']")
        ports_input.click()
        ports_input.fill("")
        ports_input.fill("8084")
        
        # Wait for debounce and API parse response
        print("Waiting for scope parse and read-back rendering...")
        page.wait_for_timeout(2000)
        
        # Ensure read-back box / card is visible
        readback_container = page.locator("text=PRE-FLIGHT SCOPE AUTHORIZATION").locator("xpath=ancestor::div[contains(@class, 'rounded-lg border')]").first
        if not readback_container.count():
            # Alternative locator
            readback_container = page.locator("text=I WILL TEST:").locator("xpath=ancestor::div[contains(@class, 'rounded-lg border')]").first
            
        print("Read-back card found:", readback_container.count() > 0)
        
        # Take full page screenshot
        page.screenshot(path=screenshot_path, full_page=True)
        print(f"Screenshot saved to {screenshot_path}")
        
        # Extract text from the read-back card
        if readback_container.count() > 0:
            text = readback_container.inner_text()
            print("=== VISIBLE TEXT OF READ-BACK BOX ===")
            print(text)
            print("=====================================")
        else:
            print("Full page text:")
            print(page.inner_text("body"))
            
        browser.close()

if __name__ == "__main__":
    main()
