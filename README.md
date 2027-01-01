# Stay Safe Online: Scam Message Checker

A website that checks a message for warning signs of a scam, in English and Telugu. Built by Samson, BSc Computer Science (AI and ML), with help from an AI assistant.

## How it works
- A Naive Bayes classifier written in C++ learns word counts from examples in `messages.txt`.
- It gives a scam score and lists words that are more common in scam examples.
- If it knows fewer than two words in a message, it says it cannot judge.
- The web server uses the cpp-httplib library (`httplib.h`).

## How to run (Windows, g++ from MSYS2)

    g++ -std=c++17 web.cpp -o web -D_WIN32_WINNT=0x0A00 -lws2_32
    .\web.exe

Then open localhost:8080 in a browser.

## Early tests on new Telugu messages

| Message | Expected | Result |
|---|---|---|
| Update your account now through a link | Risky | Risky (95/100), correct |
| Scholarship credited to your account | Safe | Safe, correct |

Two tests are not enough to measure accuracy.

## Limits
- The dataset is very small and mostly made-up examples.
- It counts words and does not understand meaning.
- It can give false alarms and miss real scams.
- It runs only on the local computer.

## Next steps
- Collect more real messages with personal details removed.
- Test on at least 50 unseen messages and count the mistakes.
- Add Hindi, put the site online, and try reading messages from photos.

If you lost money to fraud in India, call 1930.
