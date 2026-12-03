import verified

SBI = "https://sbi.bank.in/web/customer-care/contact-us/"
HDFC = "https://www.hdfc.bank.in/malayalam/contact-us/customer-care.html"
GOV = "https://financialservices.gov.in/beta/page/csft"

ENTRIES = [
    ("State Bank of India customer care", "1800 1234", SBI),
    ("State Bank of India customer care", "1800 2100", SBI),
    ("State Bank of India helpline", "1800 11 2211", SBI),
    ("State Bank of India helpline", "1800 425 3800", SBI),
    ("HDFC Bank phone banking", "1800 1600", HDFC),
    ("HDFC Bank phone banking", "1800 2600", HDFC),
    ("National Cyber Crime Helpline", "1930", GOV),
]

for name, number, source in ENTRIES:
    print(number, verified.add_contact(name, number, source))