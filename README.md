# Insider Threat Detection System

## Project Overview
The Insider Threat Detection System is a Python-based web application designed to monitor employee activities, identify suspicious behaviour, and generate security incident reports.

It helps security teams review potentially risky activities and understand recommended mitigation steps.

## Objectives
- Monitor employee activities.
- Identify suspicious employee behaviour.
- Classify activities according to risk levels.
- Generate incident reports.
- Store incident information in a database.
- Provide recommended mitigation steps.

## Technologies Used
- Python
- Flask
- HTML
- CSS
- SQLite
- Pandas
- ReportLab

## Project Structure

```text
Insider-Threat-Detection-Systems/
│
├── app.py
├── database.py
├── detection.py
├── activity_logs.csv
├── requirements.txt
└── templates/
    └── index.html
```

## Main Modules

1. Activity Monitoring
2. Insider Threat Detection
3. Risk Classification
4. Incident Management
5. PDF Incident Report Generation

## Database
SQLite is used to store incident-related information.

## Installation

Clone the repository:

```bash
git clone https://github.com/shalini7373/Insider-Threat-Detection-Systems.git
```

Move into the project directory:

```bash
cd Insider-Threat-Detection-Systems
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python app.py
```

Open the local address displayed in your terminal.

## Live Deployment

https://insider-threat-detection-systems.onrender.com

## GitHub Repository

https://github.com/shalini7373/Insider-Threat-Detection-Systems

## Testing
The application can be tested using employee activity records to check detection results, risk classifications, incident creation, and PDF report generation.

## Future Enhancements
- Real-time activity monitoring.
- Advanced machine learning-based detection.
- Email notifications.
- Enhanced security analytics and dashboards.

## Author
Shalini

## Disclaimer
This project is developed for educational and cybersecurity learning purposes. Detection results should be reviewed by an authorized security analyst.
