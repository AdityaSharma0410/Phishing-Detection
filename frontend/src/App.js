// App.js - Main React Application Component
import React, { useState, useEffect } from 'react';
import './App.css';
import axios from 'axios';

const API_URL = 'http://localhost:5000/api';

function App() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [history, setHistory] = useState([]);
  const [activeTab, setActiveTab] = useState('scanner');

  // Load history from localStorage
  useEffect(() => {
    const savedHistory = localStorage.getItem('scanHistory');
    if (savedHistory) {
      setHistory(JSON.parse(savedHistory));
    }
  }, []);

  // Save history to localStorage
  const saveToHistory = (scanResult) => {
    const newHistory = [
      {
        ...scanResult,
        timestamp: new Date().toISOString(),
        id: Date.now()
      },
      ...history.slice(0, 19) // Keep only last 20
    ];
    setHistory(newHistory);
    localStorage.setItem('scanHistory', JSON.stringify(newHistory));
  };

  const handleScan = async (e) => {
    e.preventDefault();

    if (!url.trim()) {
      setError('Please enter a URL');
      return;
    }

    setLoading(true);
    setError('');
    setResult(null);

    try {
      const response = await axios.post(`${API_URL}/predict`, {
        url: url
      });

      setResult(response.data);
      saveToHistory(response.data);
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to analyze URL. Please try again.');
      console.error('Error:', err);
    } finally {
      setLoading(false);
    }
  };

  const clearHistory = () => {
    setHistory([]);
    localStorage.removeItem('scanHistory');
  };

  const getRiskColor = (riskLevel) => {
    switch(riskLevel) {
      case 'Low': return '#10b981';
      case 'Medium': return '#f59e0b';
      case 'High': return '#ef4444';
      default: return '#6b7280';
    }
  };

  const getPredictionColor = (prediction) => {
    return prediction === 'Legitimate' ? '#10b981' : '#ef4444';
  };

  return (
    <div className="App">
      {/* Header */}
      <header className="app-header">
        <div className="container">
          <div className="header-content">
            <div className="logo-section">
              <div className="shield-icon">🛡️</div>
              <h1>PhishGuard AI</h1>
            </div>
            <p className="tagline">Advanced AI-Powered Phishing Detection</p>
          </div>
        </div>
      </header>

      {/* Navigation Tabs */}
      <div className="tabs-container">
        <div className="container">
          <div className="tabs">
            <button 
              className={`tab ${activeTab === 'scanner' ? 'active' : ''}`}
              onClick={() => setActiveTab('scanner')}
            >
              🔍 URL Scanner
            </button>
            <button 
              className={`tab ${activeTab === 'history' ? 'active' : ''}`}
              onClick={() => setActiveTab('history')}
            >
              📊 Scan History
            </button>
            <button 
              className={`tab ${activeTab === 'about' ? 'active' : ''}`}
              onClick={() => setActiveTab('about')}
            >
              ℹ️ About
            </button>
          </div>
        </div>
      </div>

      {/* Main Content */}
      <main className="main-content">
        <div className="container">

          {/* Scanner Tab */}
          {activeTab === 'scanner' && (
            <div className="scanner-section">
              <div className="scan-card">
                <h2>Scan URL for Phishing</h2>
                <p className="description">
                  Enter any URL to check if it's a legitimate website or a phishing attempt
                </p>

                <form onSubmit={handleScan} className="scan-form">
                  <div className="input-group">
                    <input
                      type="text"
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                      placeholder="Enter URL (e.g., https://example.com)"
                      className="url-input"
                    />
                    <button 
                      type="submit" 
                      className="scan-button"
                      disabled={loading}
                    >
                      {loading ? '🔄 Scanning...' : '🔍 Scan URL'}
                    </button>
                  </div>
                </form>

                {error && (
                  <div className="alert alert-error">
                    ⚠️ {error}
                  </div>
                )}

                {result && (
                  <div className="result-card">
                    <div className="result-header">
                      <h3>Scan Results</h3>
                      <span className="timestamp">
                        {new Date().toLocaleString()}
                      </span>
                    </div>

                    <div className="result-grid">
                      <div className="result-item">
                        <span className="label">URL:</span>
                        <span className="value url-text">{result.url}</span>
                      </div>

                      <div className="result-item highlight">
                        <span className="label">Prediction:</span>
                        <span 
                          className="value prediction-badge"
                          style={{ 
                            backgroundColor: getPredictionColor(result.prediction),
                            color: 'white'
                          }}
                        >
                          {result.prediction === 'Legitimate' ? '✅' : '⚠️'} {result.prediction}
                        </span>
                      </div>

                      {result.confidence && (
                        <div className="result-item">
                          <span className="label">Confidence:</span>
                          <span className="value">{result.confidence.toFixed(2)}%</span>
                        </div>
                      )}

                      {result.risk_level && (
                        <div className="result-item">
                          <span className="label">Risk Level:</span>
                          <span 
                            className="value risk-badge"
                            style={{ 
                              backgroundColor: getRiskColor(result.risk_level),
                              color: 'white'
                            }}
                          >
                            {result.risk_level}
                          </span>
                        </div>
                      )}

                      {result.phishing_probability !== undefined && (
                        <div className="result-item">
                          <span className="label">Phishing Probability:</span>
                          <div className="progress-bar">
                            <div 
                              className="progress-fill"
                              style={{ 
                                width: `${result.phishing_probability}%`,
                                backgroundColor: result.phishing_probability > 70 
                                  ? '#ef4444' 
                                  : result.phishing_probability > 40 
                                  ? '#f59e0b' 
                                  : '#10b981'
                              }}
                            >
                              {result.phishing_probability.toFixed(1)}%
                            </div>
                          </div>
                        </div>
                      )}

                      {result.features_analyzed && (
                        <div className="result-item">
                          <span className="label">Features Analyzed:</span>
                          <span className="value">{result.features_analyzed}</span>
                        </div>
                      )}
                    </div>

                    {result.prediction === 'Phishing' && (
                      <div className="alert alert-warning">
                        <strong>⚠️ Warning:</strong> This URL has been identified as a potential 
                        phishing attempt. Do not enter personal information or credentials.
                      </div>
                    )}

                    {result.prediction === 'Legitimate' && (
                      <div className="alert alert-success">
                        <strong>✅ Safe:</strong> This URL appears to be legitimate based on our analysis.
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* Features Section */}
              <div className="features-grid">
                <div className="feature-card">
                  <div className="feature-icon">🤖</div>
                  <h3>AI-Powered Detection</h3>
                  <p>Advanced machine learning algorithms analyze 30+ URL features</p>
                </div>
                <div className="feature-card">
                  <div className="feature-icon">⚡</div>
                  <h3>Real-Time Analysis</h3>
                  <p>Get instant results with our high-performance detection engine</p>
                </div>
                <div className="feature-card">
                  <div className="feature-icon">🔒</div>
                  <h3>Secure & Private</h3>
                  <p>Your data is processed securely and never stored</p>
                </div>
              </div>
            </div>
          )}

          {/* History Tab */}
          {activeTab === 'history' && (
            <div className="history-section">
              <div className="history-header">
                <h2>Scan History</h2>
                {history.length > 0 && (
                  <button onClick={clearHistory} className="clear-button">
                    🗑️ Clear History
                  </button>
                )}
              </div>

              {history.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-icon">📋</div>
                  <h3>No scan history</h3>
                  <p>Your scanned URLs will appear here</p>
                </div>
              ) : (
                <div className="history-list">
                  {history.map((item) => (
                    <div key={item.id} className="history-item">
                      <div className="history-item-header">
                        <span 
                          className="history-badge"
                          style={{ 
                            backgroundColor: getPredictionColor(item.prediction)
                          }}
                        >
                          {item.prediction}
                        </span>
                        <span className="history-time">
                          {new Date(item.timestamp).toLocaleString()}
                        </span>
                      </div>
                      <div className="history-url">{item.url}</div>
                      {item.confidence && (
                        <div className="history-confidence">
                          Confidence: {item.confidence.toFixed(1)}%
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* About Tab */}
          {activeTab === 'about' && (
            <div className="about-section">
              <div className="about-card">
                <h2>About PhishGuard AI</h2>
                <p>
                  PhishGuard AI is an advanced phishing detection system powered by 
                  machine learning. It analyzes URLs in real-time to identify potential 
                  phishing attempts and protect users from cyber threats.
                </p>

                <h3>How It Works</h3>
                <ol className="about-list">
                  <li>
                    <strong>Feature Extraction:</strong> The system extracts 30+ features 
                    from the URL including length, special characters, domain properties, 
                    and more.
                  </li>
                  <li>
                    <strong>ML Analysis:</strong> A Random Forest classifier trained on 
                    thousands of phishing and legitimate URLs analyzes these features.
                  </li>
                  <li>
                    <strong>Risk Assessment:</strong> The model provides a prediction with 
                    confidence scores and risk levels.
                  </li>
                </ol>

                <h3>Key Features Analyzed</h3>
                <ul className="features-list">
                  <li>✓ URL length and structure</li>
                  <li>✓ Presence of IP addresses</li>
                  <li>✓ HTTPS protocol usage</li>
                  <li>✓ Suspicious characters and symbols</li>
                  <li>✓ Domain and subdomain analysis</li>
                  <li>✓ URL shortening services</li>
                  <li>✓ Top-level domain reputation</li>
                </ul>

                <h3>Technology Stack</h3>
                <div className="tech-stack">
                  <span className="tech-badge">React.js</span>
                  <span className="tech-badge">Flask</span>
                  <span className="tech-badge">Python</span>
                  <span className="tech-badge">Scikit-learn</span>
                  <span className="tech-badge">Random Forest</span>
                  <span className="tech-badge">Machine Learning</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* Footer */}
      <footer className="app-footer">
        <div className="container">
          <p>&copy; 2024 PhishGuard AI. Protecting users from phishing attacks.</p>
        </div>
      </footer>
    </div>
  );
}

export default App;
