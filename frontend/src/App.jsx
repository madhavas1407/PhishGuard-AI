import { useState, useMemo, useEffect, useCallback } from "react";
import "./App.css";

const API_URL = "http://127.0.0.1:8000";

function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [features, setFeatures] = useState(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [activePage, setActivePage] = useState("Dashboard");

  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("All");

  const [history, setHistory] = useState([]);
  const [stats, setStats] = useState({
    total_scans: 0,
    phishing_detected: 0,
    legitimate_urls: 0,
    phishing_share: 0,
  });

  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [refreshing, setRefreshing] = useState(false);

  // Convert database records into frontend format
  const formatHistory = (records) => {
    return records.map((item) => ({
      ...item,
      scannedAt: item.scanned_at
        ? new Date(item.scanned_at + "Z").toLocaleString()
        : "Unknown",
    }));
  };

  // Load history from SQLite
  const loadHistory = useCallback(async () => {
    const response = await fetch(`${API_URL}/history`);

    if (!response.ok) {
      throw new Error("Unable to load scan history.");
    }

    const data = await response.json();

    setHistory(formatHistory(data.history || []));
  }, []);

  // Load dashboard statistics from SQLite
  const loadStats = useCallback(async () => {
    const response = await fetch(`${API_URL}/stats`);

    if (!response.ok) {
      throw new Error("Unable to load dashboard statistics.");
    }

    const data = await response.json();

    setStats(data);
  }, []);

  // Check backend connection
  const checkBackend = useCallback(async () => {
    try {
      const response = await fetch(`${API_URL}/health`);

      if (!response.ok) {
        throw new Error("Backend unavailable");
      }

      setBackendStatus("Connected");
    } catch {
      setBackendStatus("Disconnected");
    }
  }, []);

  // Refresh all backend data
  const refreshData = useCallback(async () => {
    setRefreshing(true);

    try {
      await Promise.all([
        loadHistory(),
        loadStats(),
        checkBackend(),
      ]);
    } catch (err) {
      setError(err.message || "Unable to refresh data.");
      setBackendStatus("Disconnected");
    } finally {
      setRefreshing(false);
    }
  }, [loadHistory, loadStats, checkBackend]);

  // Initial data loading
  useEffect(() => {
    refreshData();
  }, [refreshData]);

  // URL Scan
  async function scanURL() {
    if (!url.trim()) {
      setError("Please enter a URL first.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);
    setFeatures(null);

    try {
      // ML Prediction API
      const response = await fetch(`${API_URL}/predict-ml`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          url: url.trim(),
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "URL scanning failed."
        );
      }

      setResult(data);

      // Extract URL Features
      try {
        const featureResponse = await fetch(
          `${API_URL}/extract-features`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              url: url.trim(),
            }),
          }
        );

        if (featureResponse.ok) {
          const featureData = await featureResponse.json();
          setFeatures(featureData.features);
        }
      } catch {
        setFeatures(null);
      }

      // Reload actual database records and statistics
      await Promise.all([
        loadHistory(),
        loadStats(),
      ]);

      setBackendStatus("Connected");

    } catch (err) {
      setError(
        err.message || "Cannot connect to backend."
      );
    } finally {
      setLoading(false);
    }
  }

  // Risk Level
  function getRiskLevel(probability) {
    if (probability >= 60) return "High Risk";
    if (probability >= 30) return "Medium Risk";
    return "Low Risk";
  }

  function getRiskClass(probability) {
    if (probability >= 60) return "high-risk";
    if (probability >= 30) return "medium-risk";
    return "low-risk";
  }

  // Database Statistics
  const totalScans = stats.total_scans;
  const phishingCount = stats.phishing_detected;
  const legitimateCount = stats.legitimate_urls;
  const detectionRate = stats.phishing_share;

  // Search and Filter
  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      const matchesSearch = item.url
        .toLowerCase()
        .includes(search.toLowerCase());

      const matchesFilter =
        filter === "All" ||
        item.prediction === filter;

      return matchesSearch && matchesFilter;
    });
  }, [history, search, filter]);

  // Clear History from SQLite Database
  async function clearHistory() {
    if (
      !window.confirm(
        "Are you sure you want to delete all scan history?"
      )
    ) {
      return;
    }

    try {
      const response = await fetch(`${API_URL}/history`, {
        method: "DELETE",
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail || "Unable to clear history."
        );
      }

      setHistory([]);

      await loadStats();

      alert("Scan history deleted successfully!");

    } catch (err) {
      alert(err.message || "Unable to clear history.");
    }
  }

  // CSV Export
  function exportCSV() {
    if (history.length === 0) {
      alert("No scan history available.");
      return;
    }

    const headers = [
      "URL",
      "Prediction",
      "Phishing Probability",
      "Scan Date",
    ];

    const rows = history.map((item) => [
      item.url,
      item.prediction,
      item.phishing_probability + "%",
      item.scannedAt,
    ]);

    const csvContent = [
      headers,
      ...rows,
    ]
      .map((row) =>
        row
          .map(
            (value) =>
              `"${String(value).replace(/"/g, '""')}"`
          )
          .join(",")
      )
      .join("\n");

    const blob = new Blob(
      ["\uFEFF" + csvContent],
      { type: "text/csv;charset=utf-8;" }
    );

    const link = document.createElement("a");
    const downloadURL = URL.createObjectURL(blob);

    link.href = downloadURL;
    link.download = "PhishGuard_Scan_History.csv";

    link.click();

    URL.revokeObjectURL(downloadURL);
  }

  // Navigation
  function navigate(page) {
    setActivePage(page);
    setError("");
  }

  return (
    <div className="app">

      {/* SIDEBAR */}

      <aside className="sidebar">

        <div className="brand">
          <h2>🛡️ PhishGuard</h2>
          <span>AI SECURITY PLATFORM</span>
        </div>

        <div className="nav-section">
          <p className="nav-title">MAIN MENU</p>

          {[
            ["Dashboard", "▦"],
            ["Scanner", "⌕"],
            ["History", "◷"],
          ].map(([page, icon]) => (
            <button
              key={page}
              className={
                activePage === page
                  ? "nav-link active"
                  : "nav-link"
              }
              onClick={() => navigate(page)}
            >
              <span>{icon}</span>
              {page}
            </button>
          ))}
        </div>

        <div className="sidebar-bottom">
          <span
            className="status-dot"
            style={{
              background:
                backendStatus === "Connected"
                  ? "#22c55e"
                  : backendStatus === "Disconnected"
                  ? "#ef4444"
                  : "#eab308",
            }}
          ></span>

          Backend API

          <strong>{backendStatus}</strong>
        </div>

      </aside>

      {/* MAIN CONTENT */}

      <main className="content">

        <header className="topbar">
          <div>
            <h2>{activePage}</h2>
            <p>AI-Powered Phishing Detection Platform</p>
          </div>

          <div className="profile">
            <span>🛡️</span>
            <div>
              <strong>PhishGuard AI</strong>
              <small>Security Dashboard</small>
            </div>
          </div>
        </header>

        {/* DASHBOARD */}

        {activePage === "Dashboard" && (

          <>

            <section className="welcome">
              <div>
                <span className="tag">
                  SMART URL PROTECTION
                </span>

                <h1>
                  Detect Phishing.
                  <br />
                  <span>Stay Protected.</span>
                </h1>

                <p>
                  Analyze suspicious URLs using Machine Learning
                  and identify potential phishing threats.
                </p>

                <button
                  className="primary-button"
                  onClick={() => navigate("Scanner")}
                >
                  Start URL Scan →
                </button>
              </div>

              <div className="welcome-icon">
                🛡️
              </div>
            </section>

            {/* STATISTICS */}

            <section className="stats-grid">

              <div className="stat-card">
                <div className="stat-icon blue">🔍</div>
                <p>Total Scans</p>
                <h2>{totalScans}</h2>
                <small>Database scan records</small>
              </div>

              <div className="stat-card">
                <div className="stat-icon red">⚠️</div>
                <p>Phishing Detected</p>
                <h2 className="danger">
                  {phishingCount}
                </h2>
                <small>ML classified phishing</small>
              </div>

              <div className="stat-card">
                <div className="stat-icon green">✓</div>
                <p>Legitimate URLs</p>
                <h2 className="safe">
                  {legitimateCount}
                </h2>
                <small>ML classified legitimate</small>
              </div>

              <div className="stat-card">
                <div className="stat-icon purple">📊</div>
                <p>Phishing Share</p>
                <h2>{detectionRate}%</h2>
                <small>Of saved scan records</small>
              </div>

            </section>

            {/* RECENT HISTORY */}

            <section className="panel">

              <div className="panel-heading">
                <h2>Recent Scan Activity</h2>

                <button
                  className="text-button"
                  onClick={() => navigate("History")}
                >
                  View All →
                </button>
              </div>

              {history.length === 0 ? (
                <p className="empty">
                  No scans available. Start scanning a URL.
                </p>
              ) : (

                history.slice(0, 5).map((item) => (

                  <div
                    className="history-row"
                    key={item.id}
                  >

                    <div>
                      <strong>{item.url}</strong>
                      <small>{item.scannedAt}</small>
                    </div>

                    <div>
                      <span
                        className={
                          item.prediction === "Phishing"
                            ? "badge phishing"
                            : "badge legitimate"
                        }
                      >
                        {item.prediction}
                      </span>

                      <small>
                        {item.phishing_probability}% probability
                      </small>
                    </div>

                  </div>

                ))

              )}

            </section>

            {/* FEATURE CARDS */}

            <section className="feature-grid">

              <div className="feature-card">
                <h3>🤖 Machine Learning</h3>
                <p>
                  Random Forest model predicts potentially
                  suspicious URLs.
                </p>
              </div>

              <div className="feature-card">
                <h3>🔎 URL Analysis</h3>
                <p>
                  Extracts 13 numerical URL characteristics
                  for analysis.
                </p>
              </div>

              <div className="feature-card">
                <h3>🛡️ Threat Detection</h3>
                <p>
                  Helps identify potentially dangerous
                  website addresses.
                </p>
              </div>

            </section>

            <div style={{ textAlign: "right", marginTop: "15px" }}>
              <button
                className="text-button"
                onClick={refreshData}
                disabled={refreshing}
              >
                {refreshing ? "Refreshing..." : "↻ Refresh Dashboard"}
              </button>
            </div>

          </>

        )}

        {/* SCANNER PAGE */}

        {activePage === "Scanner" && (

          <section className="panel scanner-panel">

            <div className="section-heading">
              <span>🔍 URL SECURITY SCANNER</span>
              <h1>Analyze a Website URL</h1>
              <p>
                Enter a URL to check its predicted phishing probability.
              </p>
            </div>

            <div className="scan-input">

              <input
                type="text"
                placeholder="https://example.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") scanURL();
                }}
              />

              <button
                className="primary-button"
                onClick={scanURL}
                disabled={loading}
              >
                {loading ? "Analyzing..." : "Scan URL"}
              </button>

            </div>

            {error && (
              <div className="error-box">
                ⚠️ {error}
              </div>
            )}

            {loading && (
              <div className="loading-box">
                <div className="spinner"></div>
                <p>Analyzing URL using Machine Learning...</p>
              </div>
            )}

            {/* RESULTS */}

            {result && (

              <div className="result-box">

                <h2>Scan Results</h2>

                <div className="result-status">

                  <h1
                    className={
                      result.prediction === "Phishing"
                        ? "danger"
                        : "safe"
                    }
                  >
                    {result.prediction === "Phishing"
                      ? "⚠️ Phishing Detected"
                      : "✓ Classified as Legitimate"}
                  </h1>

                  <span
                    className={`badge ${getRiskClass(
                      result.phishing_probability
                    )}`}
                  >
                    {getRiskLevel(
                      result.phishing_probability
                    )}
                  </span>

                </div>

                <div className="probability-section">

                  <div className="probability-heading">
                    <span>Phishing Probability</span>

                    <strong>
                      {result.phishing_probability}%
                    </strong>
                  </div>

                  <div className="risk-meter">
                    <div
                      className={`risk-fill ${getRiskClass(
                        result.phishing_probability
                      )}`}
                      style={{
                        width: `${Math.min(
                          100,
                          Math.max(
                            0,
                            result.phishing_probability
                          )
                        )}%`,
                      }}
                    ></div>
                  </div>

                  <div className="risk-scale">
                    <span>Low</span>
                    <span>Medium</span>
                    <span>High</span>
                  </div>

                </div>

                <div className="result-details">

                  <div>
                    <span>Website URL</span>
                    <strong className="url-value">
                      {result.url}
                    </strong>
                  </div>

                  <div>
                    <span>ML Model</span>
                    <strong>{result.model}</strong>
                  </div>

                  <div>
                    <span>Prediction</span>
                    <strong>{result.prediction}</strong>
                  </div>

                </div>

                <div className="disclaimer">
                  ⚠️ {result.disclaimer}
                </div>

                {/* FEATURE ANALYSIS */}

                <div className="feature-analysis">

                  <h2>URL Feature Analysis</h2>

                  {!features ? (
                    <p className="empty">
                      Feature analysis is unavailable.
                    </p>
                  ) : (

                    <div className="feature-table">

                      {Object.entries(features).map(
                        ([key, value]) => (

                          <div
                            className="feature-row"
                            key={key}
                          >
                            <span>
                              {key.replaceAll("_", " ")}
                            </span>

                            <strong>{String(value)}</strong>
                          </div>

                        )
                      )}

                    </div>

                  )}

                </div>

              </div>

            )}

          </section>

        )}

        {/* HISTORY PAGE */}

        {activePage === "History" && (

          <section className="panel">

            <div className="panel-heading history-heading">
              <div>
                <h2>Scan History</h2>
                <p>Manage your previous URL scans.</p>
              </div>

              <div className="history-actions">

                <button
                  className="export-button"
                  onClick={exportCSV}
                >
                  ↓ Export CSV
                </button>

                <button
                  className="delete-button"
                  onClick={clearHistory}
                >
                  Clear History
                </button>

              </div>
            </div>

            {/* SEARCH */}

            <div className="history-controls">

              <input
                type="text"
                placeholder="Search URLs..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />

              <select
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              >
                <option value="All">All Results</option>
                <option value="Phishing">Phishing</option>
                <option value="Legitimate">Legitimate</option>
              </select>

            </div>

            {/* HISTORY LIST */}

            {filteredHistory.length === 0 ? (

              <p className="empty">
                No matching scan records found.
              </p>

            ) : (

              <div className="table-wrapper">

                <table>

                  <thead>
                    <tr>
                      <th>Website URL</th>
                      <th>Prediction</th>
                      <th>Probability</th>
                      <th>Date</th>
                    </tr>
                  </thead>

                  <tbody>

                    {filteredHistory.map((item) => (

                      <tr key={item.id}>

                        <td className="url-cell">
                          {item.url}
                        </td>

                        <td>
                          <span
                            className={
                              item.prediction === "Phishing"
                                ? "badge phishing"
                                : "badge legitimate"
                            }
                          >
                            {item.prediction}
                          </span>
                        </td>

                        <td>
                          {item.phishing_probability}%
                        </td>

                        <td>{item.scannedAt}</td>

                      </tr>

                    ))}

                  </tbody>

                </table>

              </div>

            )}

            <p className="history-count">
              Showing {filteredHistory.length} of {totalScans} records
            </p>

          </section>

        )}

        {/* FOOTER */}

        <footer className="footer">
          <p>
            PhishGuard AI © 2026 | AI-Powered Phishing Detection
          </p>
          <small>
            Experimental ML predictions are not guarantees of website safety.
          </small>
        </footer>

      </main>

    </div>
  );
}

export default App;