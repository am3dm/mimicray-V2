import React, { useState, useEffect } from 'react';
import axios from 'axios';
import './App.css';

const API_URL = 'http://localhost:3001/api';

function App() {
  return (
    <div className="app">
      <header className="header">
        <h1>Shadow-JS Dashboard</h1>
        <p className="subtitle">Noexis Mimicry Scanner</p>
      </header>
      <main className="main">
        <Scanner />
        <ScanList />
        <Stats />
      </main>
    </div>
  );
}

function Scanner() {
  const [target, setTarget] = useState('');
  const [ports, setPorts] = useState('');
  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState([]);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!target) return;

    setScanning(true);
    const portList = ports ? ports.split(',').map(p => parseInt(p.trim())) : null;

    try {
      const response = await axios.post(`${API_URL}/scans`, {
        target,
        ports: portList
      });
      
      console.log('Scan started:', response.data);
      
      pollResults(response.data.scanId);
    } catch (error) {
      console.error('Scan error:', error);
      setScanning(false);
    }
  };

  const pollResults = async (scanId) => {
    const checkResults = async () => {
      try {
        const response = await axios.get(`${API_URL}/scans/${scanId}`);
        if (response.data.results) {
          setResults(response.data.results);
          setScanning(false);
        }
      } catch (error) {
        console.error('Poll error:', error);
      }
    };

    const interval = setInterval(checkResults, 2000);
    setTimeout(() => {
      clearInterval(interval);
      setScanning(false);
    }, 60000);
  };

  return (
    <div className="card scanner">
      <h2>New Scan</h2>
      <form onSubmit={handleScan}>
        <div className="form-group">
          <input
            type="text"
            placeholder="Target IP or hostname"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            disabled={scanning}
          />
        </div>
        <div className="form-group">
          <input
            type="text"
            placeholder="Ports (optional, comma-separated)"
            value={ports}
            onChange={(e) => setPorts(e.target.value)}
            disabled={scanning}
          />
        </div>
        <button type="submit" disabled={scanning || !target}>
          {scanning ? 'Scanning...' : 'Start Scan'}
        </button>
      </form>
      {results.length > 0 && (
        <div className="results">
          <h3>Results ({results.length})</h3>
          {results.filter(r => r.status === 'open').map((r) => (
            <div key={r.port} className={`result-item ${r.status}`}>
              <span className="port">{r.port}</span>
              <span className="service">{r.service || 'Unknown'}</span>
              {r.vulnerability && (
                <span className="vulnerability">{r.cve_id}</span>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function ScanList() {
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);

  useEffect(() => {
    fetchScans();
    const interval = setInterval(fetchScans, 5000);
    return () => clearInterval(interval);
  }, []);

  const fetchScans = async () => {
    try {
      const response = await axios.get(`${API_URL}/scans`);
      setScans(response.data);
    } catch (error) {
      console.error('Fetch error:', error);
    }
  };

  const viewScan = async (scan) => {
    try {
      const response = await axios.get(`${API_URL}/scans/${scan.id}`);
      setSelectedScan(response.data);
    } catch (error) {
      console.error('View error:', error);
    }
  };

  return (
    <div className="card scan-list">
      <h2>Recent Scans</h2>
      {scans.length === 0 ? (
        <p className="empty">No scans yet</p>
      ) : (
        <ul>
          {scans.slice(0, 10).map((scan) => (
            <li key={scan.id} onClick={() => viewScan(scan)}>
              <span className="target">{scan.target}</span>
              <span className={`status ${scan.status}`}>{scan.status}</span>
              <span className="open-ports">{scan.open_ports}/{scan.total_ports}</span>
            </li>
          ))}
        </ul>
      )}
      {selectedScan && (
        <div className="modal" onClick={() => setSelectedScan(null)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <h3>Scan Results: {selectedScan.target}</h3>
            <ul className="results-list">
              {selectedScan.results?.map((r) => (
                <li key={r.id} className={r.status}>
                  <span>{r.port}</span>
                  <span>{r.service}</span>
                  {r.cve_id && <span className="cve">{r.cve_id}</span>}
                </li>
              ))}
            </ul>
            <button onClick={() => setSelectedScan(null)}>Close</button>
          </div>
        </div>
      )}
    </div>
  );
}

function Stats() {
  const [stats, setStats] = useState(null);

  useEffect(() => {
    fetchStats();
  }, []);

  const fetchStats = async () => {
    try {
      const response = await axios.get(`${API_URL}/stats`);
      setStats(response.data);
    } catch (error) {
      console.error('Stats error:', error);
    }
  };

  return (
    <div className="card stats">
      <h2>Statistics</h2>
      {stats ? (
        <div>
          <div className="stat">
            <span className="label">Total Scans</span>
            <span className="value">{stats.scans.total_scans}</span>
          </div>
          <div className="stat">
            <span className="label">Completed</span>
            <span className="value">{stats.scans.completed}</span>
          </div>
          <div className="stat">
            <span className="label">Open Ports Found</span>
            <span className="value">{stats.scans.total_open_ports}</span>
          </div>
        </div>
      ) : (
        <p className="empty">Loading...</p>
      )}
    </div>
  );
}

export default App;