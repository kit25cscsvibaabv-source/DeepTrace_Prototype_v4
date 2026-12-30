# DeepTrace v0.5

**A Cybersecurity Digital Forensics and Incident Investigation Prototype**

## About the Project

DeepTrace is an educational digital forensics prototype developed as a team project to support cybersecurity incident investigation through multi-source log analysis.

It processes CSV, JSON, LOG and TXT files, identifies suspicious activities, correlates events across different sources and presents the results through an interactive investigation workspace.

## Key Features

- Multi-source log file analysis.
- SHA-256 hashing for evidence integrity.
- Chronological event timeline.
- Visual relationship graph.
- Cross-source event correlation.
- Suspicious activity identification.
- Interactive event inspector.
- Downloadable JSON investigation report.

## Technologies Used

- Python
- Flask
- HTML5
- CSS3
- JavaScript
- Git and GitHub

## Project Structure

```text
DeepTrace/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── sample_data/
├── static/
├── templates/
└── Screenshots/
```

## Installation and Execution

### 1. Clone the repository

```bash
git clone https://github.com/kit25cscsvibaabv-source/DeepTrace_Prototype_v4.git
```

### 2. Open the project folder

```bash
cd DeepTrace_Prototype_v4
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Install dependencies

```bash
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 5. Run the application

```bash
.venv\Scripts\python.exe app.py
```

### 6. Open in your browser

Visit `http://127.0.0.1:5000` and load the sample investigation.

## Team Members

1. **VIBAA B V**
2. **TRISHA M**
3. **JOSHWIN AASEER A**
4. **LAKSHAN K**

## Project Screenshot

![DeepTrace Relationship Graph](Screenshots/relationship_graph.png.jpg)

## Note

DeepTrace is an educational prototype. Its rule-based correlations and findings support investigation but do not independently prove malicious activity or causation.

## Developed By

**DeepTrace Development Team**