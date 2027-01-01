// Step 4: website: a tiny Naive Bayes scam checker
#include "httplib.h"
#include <cctype>
#include <cmath>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>
using namespace std;

// Split a message into lowercase words. Non-English (UTF-8) bytes are kept.
vector<string> splitWords(const string& text) {
    vector<string> words;
    string word;
    for (unsigned char c : text) {
        if (c >= 128 || isalnum(c)) {
            word += static_cast<char>(tolower(c));
        } else if (!word.empty()) {
            words.push_back(word);
            word.clear();
        }
    }
    if (!word.empty()) words.push_back(word);
    return words;
}

struct Model {
    map<string, int> count[2];   // [0] = genuine, [1] = scam
    int totalWords[2] = {0, 0};
    int messages[2] = {0, 0};
    set<string> vocabulary;

    void train(const string& text, int label) {
        static const set<string> common = {"a", "an", "the", "is", "are",
                                           "this", "that", "to", "of", "for"};
        messages[label]++;
        for (const string& w : splitWords(text)) {
            if (common.count(w)) continue;   // skip common words
            count[label][w]++;
            totalWords[label]++;
            vocabulary.insert(w);
        }
    }

    // True if at least two words of the message were seen in training.
    bool knowsEnough(const string& text) const {
        int known = 0;
        for (const string& w : splitWords(text))
            if (vocabulary.count(w)) known++;
        return known >= 2;
    }

    // Words that appear relatively more often in scam messages.
    vector<string> riskyWords(const string& text) const {
        vector<string> result;
        set<string> seen;
        double size = static_cast<double>(vocabulary.size());
        for (const string& w : splitWords(text)) {
            if (!vocabulary.count(w) || !seen.insert(w).second) continue;
            auto s = count[1].find(w);
            auto g = count[0].find(w);
            double scam = ((s == count[1].end() ? 0 : s->second) + 1.0) /
                          (totalWords[1] + size);
            double safe = ((g == count[0].end() ? 0 : g->second) + 1.0) /
                          (totalWords[0] + size);
            if (scam > 2 * safe) result.push_back(w);
        }
        return result;
    }

    // Returns the chance (0 to 1) that the message is a scam.
    double scamChance(const string& text) const {
        double score[2];
        for (int label = 0; label < 2; label++) {
            score[label] = log(static_cast<double>(messages[label]) /
                               (messages[0] + messages[1]));
            for (const string& w : splitWords(text)) {
                if (!vocabulary.count(w)) continue;   // never seen: skip
                auto it = count[label].find(w);
                int n = (it == count[label].end()) ? 0 : it->second;
                score[label] += log((n + 1.0) /
                                    (totalWords[label] + vocabulary.size()));
            }
        }
        return 1.0 / (1.0 + exp(score[0] - score[1]));
    }
};

// Stops typed text from being treated as HTML.
string safeText(const string& text) {
    string out;
    for (char c : text) {
        if (c == '<') out += "&lt;";
        else if (c == '>') out += "&gt;";
        else if (c == '&') out += "&amp;";
        else out += c;
    }
    return out;
}

string page(const string& message, const string& result) {
    return "<!doctype html><html lang='en'><meta charset='utf-8'>"
           "<meta name='viewport' content='width=device-width,initial-scale=1'>"
           "<title>Stay Safe Online</title><link rel='stylesheet' href='/style.css'>"
           "<header><img src='/logo.jpg' alt='Stay Safe Online'></header>"
           "<section class='hero'><div><h1>Is this message a scam?</h1>"
           "<p>Paste it below and check for warning signs before you click or pay.</p>"
           "</div></section><main>"
           "<form class='card' method='post' action='/check#result'>"
           "<textarea name='message' rows='6' required placeholder='Paste the message here'>" +
           safeText(message) +
           "</textarea><p><button>Check</button></p></form>" + result +
           "<div class='posters'><img src='/scams.jpg' alt='Common online scams and how to stay safe'>"
           "<img src='/safe.jpg' alt='Tips to protect your personal data'></div>"
           "<p><small>A student project. It can be wrong. "
           "If you lost money to fraud in India, call 1930.</small></p></main></html>";
}

int main() {
    ifstream file("messages.txt");
    if (!file) {
        cout << "Cannot open messages.txt. Put it in this folder.\n";
        return 1;
    }

    Model model;
    vector<pair<string, int>> testSet;
    string line;
    int total = 0;
    while (getline(file, line)) {
        // Each line looks like: scam|message   or   safe|message
        size_t bar = line.find('|');
        if (bar == string::npos) continue;
        string tag = line.substr(0, bar);
        if (tag != "scam" && tag != "safe") continue;
        int label = (tag == "scam") ? 1 : 0;
        string text = line.substr(bar + 1);

        // Keep 2 of every 10 messages hidden for testing.
        if (total % 10 >= 8) testSet.push_back({text, label});
        else model.train(text, label);
        total++;
    }
    if (model.messages[0] == 0 || model.messages[1] == 0) {
        cout << "Need both scam and safe messages.\n";
        return 1;
    }

    int answered = 0, correct = 0;
    for (const auto& item : testSet) {
        if (!model.knowsEnough(item.first)) continue;
        answered++;
        int guess = model.scamChance(item.first) >= 0.5 ? 1 : 0;
        if (guess == item.second) correct++;
    }
    cout << "Loaded " << total << " messages.\n";
    cout << "Test: " << correct << " correct out of " << answered
         << " answered (" << testSet.size() << " test messages).\n";

    httplib::Server server;

    server.set_mount_point("/", "./public");

    server.Get("/", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(page("", ""), "text/html; charset=utf-8");
    });

    server.Post("/check", [&](const httplib::Request& req, httplib::Response& res) {
        string message = req.get_param_value("message");
        string result;
        if (!model.knowsEnough(message)) {
            result = "<div class='card unknown' id='result'><h2>Not enough information to judge this message.</h2></div>";
        } else {
            int percent = static_cast<int>(round(model.scamChance(message) * 100));
            result = string("<div class='card ") + (percent >= 50 ? "risk" : "ok") +
                     "' id='result'><h2>Scam score: " + to_string(percent) + "/100</h2><p>" +
                     (percent >= 50 ? "Looks risky. Verify before acting."
                                    : "No strong warning signs, but stay careful.") +
                     "</p>";
            vector<string> reasons = model.riskyWords(message);
            if (!reasons.empty()) {
                result += "<p>Words common in scam examples:";
                for (const string& w : reasons) result += " " + safeText(w);
                result += "</p>";
            }
        }
        if (model.knowsEnough(message)) result += "</div>";
        res.set_content(page(message, result), "text/html; charset=utf-8");
    });

    cout << "Open http://localhost:8080 in your browser. Press Ctrl+C to stop.\n";
    if (!server.listen("127.0.0.1", 8080)) {
        cout << "Could not start. Port 8080 may be in use.\n";
        return 1;
    }
}
