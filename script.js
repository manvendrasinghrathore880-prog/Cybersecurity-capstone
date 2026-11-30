// Phishing Website Detection System
// It checks only the text of the URL. It never opens the website.

const shorteners = ["bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly"];
const keywords = ["login", "verify", "update", "secure", "account", "bank", "free", "gift", "password"];
const riskyEndings = ["tk", "ml", "ga", "cf", "gq", "xyz", "top"];

// A small sample list of brands and their real domains
const brands = {
  paypal: ["paypal.com"],
  google: ["google.com", "google.co.in"],
  amazon: ["amazon.com", "amazon.in"],
  microsoft: ["microsoft.com"],
  facebook: ["facebook.com"]
};

// Gets the main domain, e.g. mail.google.com gives google.com
function getMainDomain(host) {
  const parts = host.split(".");
  const secondLast = parts[parts.length - 2];
  const commonSecond = ["co", "com", "org", "net", "gov", "ac", "edu"];
  let count = 2;
  if (parts[parts.length - 1].length === 2 && commonSecond.includes(secondLast)) {
    count = 3;
  }
  return parts.slice(-count).join(".");
}

// Main function: returns score, verdict and reasons (or an error)
function analyzeURL(input) {
  let text = input.trim();

  if (text === "") {
    return { error: "Please enter a URL." };
  }
  if (text.includes(" ")) {
    return { error: "A URL cannot contain spaces." };
  }

  const hasScheme = text.includes("://");
  if (!hasScheme) {
    text = "https://" + text;
  }

  let url;
  try {
    url = new URL(text);
  } catch (e) {
    return { error: "This is not a valid URL." };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { error: "Only http and https links can be checked." };
  }

  const host = url.hostname.replace(/\.$/, "");
  const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith("[");

  if (!isIP && !host.includes(".")) {
    return { error: "Please enter a complete domain name." };
  }

  let score = 0;
  const reasons = [];

  function addRisk(points, message) {
    score += points;
    reasons.push(message + " (+" + points + ")");
  }

  if (url.protocol === "http:") {
    addRisk(15, "Connection does not use HTTPS");
  }
  if (isIP) {
    addRisk(50, "IP address is used instead of a domain name");
  }
  if (url.username !== "") {
    addRisk(50, "The @ symbol can hide the real destination");
  }
  if (text.length > 75) {
    addRisk(10, "URL is very long");
  }
  if (url.port !== "") {
    addRisk(10, "Unusual port number is used");
  }

  const words = keywords.filter(function (word) {
    return text.toLowerCase().includes(word);
  });
  if (words.length > 0) {
    addRisk(words.length > 1 ? 25 : 10, "Suspicious words found: " + words.join(", "));
  }

  // These checks make sense only for domain names, not IP addresses
  if (!isIP) {
    const mainDomain = getMainDomain(host);
    const labels = host.split(".");
    const ending = labels[labels.length - 1];
    const extra = host.replace(/^www\./, "").split(".").length - mainDomain.split(".").length;

    if (extra >= 3) {
      addRisk(15, "Too many subdomains");
    }
    if (mainDomain.replace(/xn--[^.]*/g, "").includes("-")) {
      addRisk(10, "Hyphen found in the main domain");
    }
    if (shorteners.includes(mainDomain)) {
      addRisk(25, "Shortened link hides the final website");
    }
    if (riskyEndings.includes(ending)) {
      addRisk(15, "Domain ending ." + ending + " is on our watch list");
    }
    if (labels.some(function (label) { return label.startsWith("xn--"); })) {
      addRisk(30, "Internationalised (punycode) domain may imitate another name");
    }

    // Look-alike check: treat 1 as l and 0 as o
    const tokens = labels.slice(0, -1).join("-").replace(/1/g, "l").replace(/0/g, "o").split("-");

    for (const brand in brands) {
      if (tokens.includes(brand) && !brands[brand].includes(mainDomain)) {
        addRisk(40, "Possible imitation of the brand '" + brand + "'");
        break;
      }
    }
  }

  score = Math.min(score, 100);

  let verdict = "Low Risk";
  if (score >= 50) {
    verdict = "High Risk - Likely Phishing";
  } else if (score >= 25) {
    verdict = "Suspicious - Be Careful";
  }

  if (reasons.length === 0) {
    reasons.push("No warning signs found by our rules");
  }
  if (!hasScheme) {
    reasons.push("Note: http/https was not typed, so the HTTPS check was not done");
  }

  return { score: score, verdict: verdict, reasons: reasons };
}

// ---------- Code that connects the logic to the web page ----------
if (typeof document !== "undefined") {
  const urlInput = document.getElementById("urlInput");
  const errorText = document.getElementById("error");
  const resultBox = document.getElementById("resultBox");
  const historyList = document.getElementById("historyList");
  const history = [];

  function fillList(list, items) {
    list.innerHTML = "";
    items.forEach(function (item) {
      const li = document.createElement("li");
      li.textContent = item; // textContent is safe from code injection
      list.appendChild(li);
    });
  }

  function checkURL() {
    const result = analyzeURL(urlInput.value);

    if (result.error) {
      errorText.textContent = result.error;
      resultBox.classList.add("hidden");
      return;
    }

    errorText.textContent = "";
    resultBox.classList.remove("hidden");

    let color = "green";
    if (result.score >= 50) {
      color = "#c62828";
    } else if (result.score >= 25) {
      color = "#b26a00";
    }

    const verdict = document.getElementById("verdict");
    verdict.textContent = result.verdict;
    verdict.style.color = color;
    document.getElementById("scoreText").textContent = "Risk score: " + result.score + " / 100";
    document.getElementById("barFill").style.width = result.score + "%";
    document.getElementById("barFill").style.background = color;
    fillList(document.getElementById("reasonList"), result.reasons);

    history.unshift(urlInput.value.trim() + " : " + result.verdict + " (" + result.score + ")");
    if (history.length > 5) {
      history.pop();
    }
    fillList(historyList, history);
  }

  document.getElementById("checkBtn").addEventListener("click", checkURL);

  urlInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter") {
      checkURL();
    }
  });

  document.getElementById("clearBtn").addEventListener("click", function () {
    urlInput.value = "";
    errorText.textContent = "";
    resultBox.classList.add("hidden");
  });
}

// Lets us test the logic using Node.js (ignored by the browser)
if (typeof module !== "undefined") {
  module.exports = { analyzeURL };
}
