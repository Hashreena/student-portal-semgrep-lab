# Secure Student Portal

A small Flask web application for a university student portal.

## Included security features

- Password hashing using Werkzeug password hashing
- Generic login error to reduce username enumeration
- Login throttling after repeated failed attempts
- CSRF token validation on state-changing forms
- Role-based access control for student, lecturer, and admin pages
- Object-level authorization for assignment downloads
- Secure file upload checks: extension, size limit, secure filename, simple file signature check
- Output escaping for messages to reduce stored XSS risk
- Re-authentication before profile update
- Audit logs for security-critical events
- HTTPOnly and SameSite session cookie settings

## Demo accounts

- student1 / Student@123
- student2 / Student@456
- lecturer1 / Lecturer@123
- admin1 / Admin@12345
