"""MANIFEST Threat Monitor — automated threat monitoring and response.

Package modules correspond to the task stages:

* ``sources``  — stage 1, data collection: Suricata logs, VirusTotal and Vulners APIs;
* ``analysis`` — stage 2, searching for suspicious IPs, CVEs and software in logs;
* ``correlation`` and ``risk`` — source correlation and risk assessment (block A);
* ``response`` and ``notify`` — stage 3, response: blocking, notifications, journal;
* ``report`` and ``charts`` — stage 4, JSON/CSV/HTML report and PNG charts.
"""

__version__ = "2.0.0"
APP_NAME = "MANIFEST Threat Monitor"
