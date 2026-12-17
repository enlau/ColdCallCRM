Cold Call Studio is a full-stack CRM for web design agencies, supporting the workflow from prospecting and cold calls to ongoing client website management. Built with Python, Flask, SQLite and Vanilla JavaScript, it combines a responsive dark-mode interface with persistent database storage and file uploads. Features include searchable lead profiles, sales status tracking, follow-up scheduling, tagged activity notes, client assets, CSV imports and database backups. 
Technology stack

Backend - Python 3.11 and Flask 3.1	
Request routing, business logic, input validation and JSON API endpoints.

Interface - HTML5, Tailwind CSS 4, custom CSS and JavaScript	Responsive layouts, interactive client drawers and Fetch API requests. Tailwind loads via CDN.

Templates - Jinja2 - Server-rendered HTML for the login screen and CRM workspace.

Database - SQLite and Python sqlite3	
Relational storage, foreign keys, parameterised SQL and transactional CSV imports.

File storage - Local or server filesystem	
Photos, logos and PDFs saved to disk; file metadata and captions stored in SQLite.

Security - Werkzeug and Flask sessions	Scrypt password hashing, signed session cookies, CSRF tokens and failed-login cooldowns.

The browser sends requests to Flask, which reads and writes SQLite records and manages uploaded files. CRM data is persisted on disk rather than in browser storage. On the hosted deployment, the database and uploads sit outside the public web directory, and session cookies use Secure, HttpOnly and SameSite protections.

Key capabilities

Lead search and status filters • Dashboard statistics • Overdue follow-up indicators • Call and request timelines • Issue resolution tracking • Asset galleries and captions • Editable call scripts • CSV import and SQLite backup downloads
