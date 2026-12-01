# Crookie

This project launches a real browser, visits a URL, and collects:

- HTTP cookies  
- `localStorage` keys  
- `sessionStorage` keys  

It then applies simple heuristics to:

- Classify cookies (essential, analytics, advertising, preferences, security, unknown)  
- Flag risk hints (long-lived, non-secure on HTTPS, JavaScript-readable)  
- Compute an overall **privacy score** for the site  
- Optionally **simulate cookie consent** and compare pre- vs post-consent cookies  
- Generate a **HTML report** you can open in a browser  

You can run it either from the **command line** or via a **Tkinter desktop GUI**.

---

## Requirements

- Python 3.11 (or 3.10+ should work)
- Google Chrome or Chromium installed
- `pip` available

Python dependencies are listed in `requirements.txt` and include:

- `undetected-chromedriver`
- `selenium`
- `tk`
- plus standard libraries used by the project

---

## Project Structure

     UCCS-CS4930-GP/
     ├── .github/workflows/
     │   └── ci.yml
     ├── app_gui.py           # Tkinter desktop GUI for running extractions
     ├── cookie_handler.py    # Command-line interface (CLI) wrapper
     ├── extractor.py         # Core logic: browser automation, cookies, storage, analysis
     ├── report_html.py       # Generates HTML privacy report from extraction results
     ├── requirements.txt     # Python dependencies
     ├── templates/
     │   └── cookie_report.html   # HTML template used by report_html.py
     |   └── cookie_report.css    # css template used by report_html.py
     └── README.md            # Project overview and usage instructions

## Setup

1. **Create and activate a virtual environment**

   Run:

       python -m venv .venv

   On **Windows**:

       .venv\Scripts\activate

   On **macOS / Linux**:

       source .venv/bin/activate

2. **Upgrade pip and install dependencies**

       pip install --upgrade pip
       pip install -r requirements.txt

## How to Run

You can run Crookie either from the **command line** or using the **Tkinter GUI**.

---

### Option 1: Command-Line (CLI)

1. Make sure your virtual environment is activated and dependencies are installed (see **Setup**).

2. Run the cookie extractor against a URL:

       python cookie_handler.py https://example.com

3. Follow any prompts in the terminal (if applicable).  
   When the run completes, check the terminal output for the path to the generated HTML report.

---

### Option 2: Tkinter Desktop GUI

1. With the virtual environment activated, start the GUI:

       python app_gui.py

2. In the window that opens:

   - Enter the target URL.
   - Adjust any available options (if needed).
   - Click the button to start the extraction / scan.

3. When it finishes, the GUI will indicate where the HTML report was saved so you can open it in your browser.
     
## Project Plan

- **Task List**:
  - `Project Setup & Research`
    - Research cookie auditing methods & existing tools
    - Decide on tech stack (I.E. requests vs Selenium, reporting format)
    - Github repository already created
  - `Core Development`
    - Implement cookie scanner (fetch cookies, domains, expiry, flags)
    - Implement cookie classification (session vs persistent, tracker identification)
    - Build report generator (CSV, HTML, PDF)
  - `Web Interface`
    - Develop flask frontend (simple form to enter URL)
    - Display results in browser
    - Allow export of reports
  - `Privacy Scoring System`
    - Define scoring criteria (numbers of trackers, persistence length, secure flags)
    - Implement automated score calculation
    - Display/explain score in reports
  - `Testing & Debugging`
    - Test with popular websites (as permitted) new, e-commerce, social media
    - Verify cookie detection accuracy
    - Fix bugs and optimize performance
  - `Documentation & Presentation`
    -  Write user instructions
    -  Prepare project reports/slides
    -  practice /demo presentation
  
- **Task Assignment**:
  - `Reese N.`: ML & Backend
  - `Maxwell H.`: BE & Extractor
  - `Matthew H.`: FE & Graph

- **Timeline**:
    - `Week 1-2`:
      Research cookie auditing methods, finalize tech stack
    - `Week 3-4`:
      Build cookie scanner prototype (fetch
    - `Week 5`:
      Extended scanner (session vs persistent cookies, tracker detection basic)
    - `Week 6`:
      Report generator (CSV output first, then HTML/PDF)
    - `Week 7`:
      Flask interface prototype (URL input, display raw cookie data)
    - `Week 8-9`:
      Privacy scoring system: define criteria + implement logic
    - `Week 10`:
      Integration: scanner + scoring + reporting + Flask
    - `Week 11`:
      Testing with mult websites (social, e-commerce, news, etc.) adjust scoring
    - `Week 12`:
      Buffer week: bug fixes, performance tweaks, optional features (crawling, auto-labeling)
    - `Week 13`:
      Documentation: user guide, technical write-up
    - `Week 14`:
      Final polish: prepare slides/presentation, last-minute fixes

- **Accountability plan**:
  - `Weekly check-ins`: 30–45 min, status + blockers.

## Gantt Chart

<img width="1116" height="512" alt="image" src="https://github.com/user-attachments/assets/cde4afd5-480b-4d8f-94ee-125760ead9c4" />


### Project Management Notes:

If time permits, we may add extended features such as:
  - Crawling multiple pages
  - Automatically labeling cookie types (analytics, advertising, functional)
  - Providing explanations and notes on privacy scoring

### Resources

- `Weekly report File`
- `Project brief File`
- `Brainstorming session File`
- `Research File`
- `Marketing assets File`

