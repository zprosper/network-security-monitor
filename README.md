# 🛡️ Network Security Monitor

**Version 1.0 | Python | Windows | Network Security**

A Python-based network monitoring application featuring real-time connection tracking, historical analysis, behavioral intelligence, and interactive geographic visualization.

Built as an independent software development project to explore cybersecurity, network analysis, database architecture, and full-stack application development.

## ✨ Features

- **Live Network Monitoring:** Track active connections, applications, protocols, and remote destinations.
- **Connection History:** Maintain persistent records with first-seen, last-seen, and observation counts.
- **Destination Intelligence:** Identify new destinations, track historical activity, and acknowledge reviewed connections.
- **Behavioral Analysis:** Analyze application activity, destination frequencies, and historical patterns.
- **Geographic Visualization:** Display approximate remote IP locations on an interactive map using GeoLite2.
- **Monitoring Sessions:** Track scan activity, session history, and interrupted sessions.
- **Database Protection:** Automatic SQLite backups, integrity verification, and recovery testing.
- **Interactive Dashboard:** Custom Liquid Glass interface with searchable tables, sorting, and contextual information.

## 🛠️ Technology Stack

| Component | Technology |
|---|---|
| Backend | Python |
| Network Monitoring | psutil |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Geographic Data | GeoLite2, geoip2 |
| Platform | Windows |
| Version Control | Git & GitHub |

## 🖥️ Dashboard

The application features a custom browser-based dashboard served locally by Python.

Key views include:

- Live Connections
- Connection History
- Application Intelligence
- New Destinations
- Geographic Network Map
- Behavior Baselines
- Application Behavior
- Monitoring Sessions
- Database Protection

### Live Network Monitoring

![Network Security Monitor Dashboard](screenshots/dashboard.png)

### Connection History

![Connection History](screenshots/connection-history.png)

### Application Intelligence

![Application Intelligence](screenshots/application-intelligence.png)

## 🚀 Getting Started

**Requirements:** Windows, Python 3, and the dependencies listed in `requirements.txt`.

1. Clone the repository.
2. Create and activate a Python virtual environment.
3. Install dependencies using `pip install -r requirements.txt`.
4. Add a compatible GeoLite2 City database.
5. Run `python main.py`.

The application launches a locally hosted dashboard.

## 🔐 Privacy & Limitations

Network observations are stored locally in SQLite. Geographic lookups use an offline GeoLite2 database.

The application monitors connection metadata, not packet contents. Geographic locations are approximate, and unusual activity does not necessarily indicate a security threat.

Designed for educational purposes and monitoring systems the user owns or is authorized to administer.

## 📈 Future Development

- Explainable connection risk indicators
- Advanced anomaly detection
- Improved historical visualizations
- Enhanced filtering and reporting
- Additional performance and stability improvements

## 👨‍💻 Author

**Zachary**

Independent software development project focused on Python, cybersecurity, network monitoring, and application engineering.

---

*Network Security Monitor v1.0 | Making network activity more visible and understandable.*