# 🏛️ NIT Hamirpur — Digital Hostel & Gate Pass Management System

[![Node.js](https://img.shields.io/badge/Node.js-v20%2B-green.svg)](https://nodejs.org/)
[![React](https://img.shields.io/badge/React-v19-61dafb.svg)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-v5%2Fv6-blue.svg)](https://www.typescriptlang.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-v15%2B-336791.svg)](https://www.postgresql.org/)
[![Tailwind CSS](https://img.shields.io/badge/TailwindCSS-v4-38bdf8.svg)](https://tailwindcss.com/)
[![License: ISC](https://img.shields.io/badge/License-ISC-yellow.svg)](https://opensource.org/licenses/ISC)

An enterprise-grade, multi-tiered digital outpass, hostel management, and gate security ecosystem engineered specifically for **National Institute of Technology Hamirpur (NIT Hamirpur)**. The system modernizes student movement tracking, automates multi-level administrative approvals, eliminates paper outpasses, and equips campus security gates with offline-resilient, hardware-fingerprinted scanning terminals.

---

## 📑 Table of Contents

- [Ecosystem Architecture](#-ecosystem-architecture)
- [Repository Index](#-repository-index)
- [Core Workflows & Lifecycles](#-core-workflows--lifecycles)
  - [1. Student Outpass Lifecycle](#1-student-outpass-lifecycle)
  - [2. Multi-Level Role Hierarchy & Access Control](#2-multi-level-role-hierarchy--access-control)
  - [3. Dual-Gate Verification Flow](#3-dual-gate-verification-flow)
  - [4. Offline-First Guard Sync Engine](#4-offline-first-guard-sync-engine)
  - [5. Hardware Fingerprinting & Terminal Licensing](#5-hardware-fingerprinting--terminal-licensing)
- [Tech Stack Overview](#-tech-stack-overview)
- [Directory Structure](#-directory-structure)
- [Monorepo Setup & Local Development](#-monorepo-setup--local-development)
  - [Prerequisites](#prerequisites)
  - [Quick Start](#quick-start)
  - [Port Allocation Matrix](#port-allocation-matrix)
- [Environment Configuration Matrix](#-environment-configuration-matrix)
- [Docker Deployment](#-docker-deployment)
- [Security & Compliance](#-security--compliance)
- [Authors & Maintainers](#-authors--maintainers)

---

## 🏛️ Ecosystem Architecture

The platform is structured into **four specialized, decoupled sub-systems** that communicate over secure REST APIs and WebSocket/polling sync protocols:

```mermaid
graph TD
    subgraph "Clients Layer"
        STU["📱 Student Portal<br/>(hostel-frontend)<br/>React 19 + TailwindCSS"]
        AUTH["🏢 Authority Portal<br/>(hostel-authority)<br/>Chief Warden / Warden / Attendant"]
        GUARD_MAIN["🛡️ Main Gate Terminal<br/>(hostel-guard)<br/>Dexie IDB + QR Scanner"]
        GUARD_HOSTEL["🚪 Hostel Gate Terminal<br/>(hostel-guard)<br/>Hostel Verification"]
    end

    subgraph "API & Security Layer"
        API["⚙️ Backend API Gateway<br/>(hostel-backend)<br/>Express.js + Helmet + CORS + Rate Limiter"]
        AUTH_MD["🔐 RBAC & JWT Middleware"]
        DEV_GATE["🔒 Hardware Fingerprint & Device Gatekeeper"]
    end

    subgraph "Persistence & External Services"
        DB[("🐘 PostgreSQL Database<br/>Neon / AWS RDS / Local")]
        MAILGUN["📧 Mailgun API<br/>OTP Email Verification"]
    end

    STU -->|"Student Signup/Login & Apply Outpass"| API
    AUTH -->|"Approve Outpass & Manage Allocations"| API
    GUARD_MAIN -->|"Delta Sync & Gate Log Actions"| API
    GUARD_HOSTEL -->|"Delta Sync & Hostel Log Actions"| API

    API --> AUTH_MD
    API --> DEV_GATE
    API --> DB
    API --> MAILGUN
```

---

## 📂 Repository Index

Each repository is fully self-contained with its own configuration, Dockerfile, build pipeline, and dedicated documentation:

| Repository / Directory | Role & Target Audience | Key Technologies | GitHub Repository & Documentation |
| :--- | :--- | :--- | :--- |
| [**`hostel-backend`**](./hostel-backend/README.md) | Central REST API engine, PostgreSQL database models, JWT authentication, role authorization, guard device licensing, email OTP service. | Node.js, Express, PostgreSQL (`pg`), JWT, Mailgun, Helmet | [🔗 `workonlly/hostel-backend`](https://github.com/workonlly/hostel-backend)<br/>[📄 Backend Docs](./hostel-backend/README.md) |
| [**`hostel-frontend`**](./hostel-frontend/README.md) | Student web application for applying for local/home outpasses, real-time status tracking, and dynamic gate-pass QR generation. | React 19, TypeScript, Vite, TailwindCSS v4, React Router v7 | [🔗 `workonlly/hostel-frontend`](https://github.com/workonlly/hostel-frontend)<br/>[📄 Frontend Docs](./hostel-frontend/README.md) |
| [**`hostel-authority`**](./hostel-authority/README.md) | Multi-role administrative dashboard for **Chief Wardens**, **Hostel Wardens**, and **Hostel Attendants** to review outpasses, allocate staff, and monitor hostel activity. | React 19, TypeScript, Vite, TanStack Query v5, jsPDF, Lucide | [🔗 `workonlly/hostel-authority`](https://github.com/workonlly/hostel-authority)<br/>[📄 Authority Docs](./hostel-authority/README.md) |
| [**`hostel-guard`**](./hostel-guard/README.md) | High-speed, offline-first security terminal running at Main Gates and Hostel Gates. Features camera barcode/QR scanning, day-scholar logging, and local IndexedDB caching. | React 19, TypeScript, Vite, Dexie.js (IndexedDB), FingerprintJS | [🔗 `workonlly/hostel-guard`](https://github.com/workonlly/hostel-guard)<br/>[📄 Guard Docs](./hostel-guard/README.md) |

---

## 🔄 Core Workflows & Lifecycles

### 1. Student Outpass Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor Student
    participant Frontend as hostel-frontend
    participant Backend as hostel-backend
    actor Attendant as Hostel Attendant
    actor Warden as Hostel Warden
    participant Guard as hostel-guard (Main Gate)

    Student->>Frontend: Fill Outpass Form (Local / Home / Outstation)
    Frontend->>Backend: POST /api/outpass/apply
    Backend-->>Backend: Check Hostel Cutoff Time & Existing Passes
    
    alt Local Outpass
        Backend->>Attendant: Appears in Attendant Pending Queue
        Attendant->>Backend: Approve / Reject (with remark)
    else Home / Outstation Outpass
        Backend->>Warden: Appears in Warden Approval Queue
        Warden->>Backend: Approve / Reject (with remark)
    end

    Backend-->>Frontend: Status updated to 'Approved'
    Frontend->>Student: Displays QR Code with Outpass ID & Student Info
    
    Student->>Guard: Present QR Code at Main Gate
    Guard->>Guard: Scan & Verify locally (IndexedDB)
    Guard->>Backend: Push Exit Action Log (Student: Out)
    
    Student->>Guard: Scan QR upon return to campus
    Guard->>Backend: Push Entry Action Log (Student: In)
```

---

### 2. Multi-Level Role Hierarchy & Access Control

| Role | Portal / Application | Permissions & Responsibilities |
| :--- | :--- | :--- |
| **Student** | `hostel-frontend` | • Register using institutional `@nith.ac.in` email and OTP verification.<br/>• Apply for Local, Home, and Emergency Outpasses.<br/>• View past outpass history, current live status, and verification QR code.<br/>• Cancel pending outpass requests. |
| **Hostel Attendant** | `hostel-authority` | • Review, approve, or reject daily **Local Outpasses** for allotted hostel.<br/>• Add administrative remarks and feedback on rejections.<br/>• Inspect student room occupancy and resident roster. |
| **Hostel Warden** | `hostel-authority` | • Review, approve, or reject **Home / Outstation Leave** requests.<br/>• Assign and manage Hostel Attendants for their specific hostel.<br/>• Monitor student movement, late return violations, and hostel occupancy.<br/>• Access student profiles, emergency parent contacts, and medical records. |
| **Chief Warden** | `hostel-authority` | • Institute-wide authority over all hostels.<br/>• Allot and reassign Wardens across all campus hostels.<br/>• Register, activate, authorize, and revoke **Guard Terminal Devices**.<br/>• Institute-wide audit reporting, export logs (PDF/Excel), and security analytics. |
| **Main Gate Guard** | `hostel-guard` | • Scan student QR/barcodes or search roll numbers at campus entry/exit gates.<br/>• Verify outpass validity against local IndexedDB cache in offline/online mode.<br/>• Log Day Scholar entry and exit events.<br/>• View live gate activity feeds. |
| **Hostel Gate Guard** | `hostel-guard` | • Verify entry and exit at individual hostel checkpoints.<br/>• Record night check-ins and flag curfews/late entries. |

---

### 3. Dual-Gate Verification Flow

The system supports granular dual-perimeter security:

```mermaid
flowchart LR
    A[Student in Hostel Room] -->|Hostel Gate Exit| B(Hostel Gate Guard)
    B -->|Hostel Status: Out| C[Moving inside Campus]
    C -->|Main Campus Gate Exit| D(Main Gate Guard)
    D -->|Campus Status: Out| E[Outside Campus]
    E -->|Main Campus Gate Entry| F(Main Gate Guard)
    F -->|Campus Status: In| G[Inside Campus]
    G -->|Hostel Gate Entry| H(Hostel Gate Guard)
    H -->|Hostel Status: In| I[Checked Back In Hostel]
```

---

### 4. Offline-First Guard Sync Engine

To guarantee zero latency and prevent gate bottlenecks during network dropouts, the Guard Terminal (`hostel-guard`) uses an **offline-first local database (Dexie.js / IndexedDB)**:

1. **Background Pull Sync:** The terminal polls `/api/guard/sync` at regular intervals to download approved outpasses into IndexedDB.
2. **Instant Local Lookup:** Gate verification executes against local browser IndexedDB in under **10ms**.
3. **Action Queue Buffering:** When a guard marks an entry or exit, an action record with a client-generated UUID is queued in `action_logs` with `sync_status: 'PENDING'`.
4. **Resilient Push Sync:** When internet connectivity is restored (monitored via `useNetwork`), all pending logs are batch-posted to `/api/guard/actions` and acknowledged idempotently.

---

### 5. Hardware Fingerprinting & Terminal Licensing

Guard devices are strictly locked to authorized physical hardware to prevent credential leaks:

```mermaid
graph TD
    A["Guard opens Terminal on Browser"] --> B["Compute FingerprintJS Hash (WebGL, Canvas, Screen, Audio)"]
    B --> C{"Is Device Registered & Approved?"}
    C -->|No| D["Show Device Activation Form"]
    D --> E["Guard enters Phone + Chief Warden Activation Code"]
    E --> F["Backend validates code via crypto.timingSafeEqual"]
    F --> G["Chief Warden approves Device in Authority Portal"]
    G --> H["Device receives signed Device Token"]
    C -->|Yes| I["Unlock Guard Scanning Dashboard"]
```

---

## 🛠️ Tech Stack Overview

```
├── Backend Services
│   ├── Runtime: Node.js (v20+ / v24)
│   ├── Framework: Express.js 4.19
│   ├── Database: PostgreSQL (with uuid-ossp & pgcrypto)
│   ├── Auth: JWT (jsonwebtoken), bcryptjs, cookie-parser
│   ├── Security: Helmet, CORS whitelist, Express-Rate-Limit, Timing-Safe crypto
│   └── Email: Mailgun API (form-data + mailgun.js)
│
├── Frontend Client Applications
│   ├── UI Engine: React 19 + TypeScript
│   ├── Build Tool: Vite 6 / Vite 8 + Rolldown/Babel
│   ├── Styling: TailwindCSS v4 + PostCSS
│   ├── State & Caching: TanStack React Query v5 (hostel-authority, hostel-frontend)
│   ├── Routing: React Router DOM v7
│   ├── Local Database: Dexie.js (hostel-guard IndexedDB)
│   ├── Device Fingerprint: @fingerprintjs/fingerprintjs (hostel-guard)
│   ├── Scanning: html5-qrcode, qrcode.react
│   └── Icons & Export: Lucide React, jsPDF, jspdf-autotable
```

---

## 📁 Directory Structure

```plaintext
nith/
├── README.md                          # Master Ecosystem Documentation (This file)
│
├── hostel-backend/                    # Core REST API & Database Engine
│   ├── README.md                      # Backend Comprehensive Documentation
│   ├── Dockerfile                     # Alpine-based Node.js container
│   ├── index.js                       # Express app bootstrap & route registration
│   ├── auth/                          # Student & Authority authentication routes
│   ├── authority/                     # Chief Warden, Warden & Attendant controllers
│   ├── guard/                         # Guard device activation, sync & gate APIs
│   ├── outpass/                       # Outpass application & lifecycle routes
│   ├── db/                            # PostgreSQL pool & migration scripts
│   ├── middleware/                    # RBAC, Rate Limiter, Guard Device Auth
│   ├── scripts/                       # Database seeders (hostels, staff, admin)
│   └── utils/                         # ApiError, ApiResponse, asyncHandler
│
├── hostel-frontend/                   # Student Web Portal
│   ├── README.md                      # Student Portal Documentation
│   ├── Dockerfile                     # Nginx + Static Build container
│   ├── nginx.conf                     # Nginx SPA reverse proxy & fallback
│   ├── index.html                     # SPA HTML shell
│   ├── src/
│   │   ├── auth/                      # Student Login, Signup & OTP Verification
│   │   ├── students/                  # Dashboard, Outpass Form, Active Pass QR
│   │   └── utils/                     # Axios/Fetch API client & token handler
│   └── package.json
│
├── hostel-authority/                  # Multi-Tier Administrative Portal
│   ├── README.md                      # Authority Portal Documentation
│   ├── Dockerfile                     # Nginx production container
│   ├── nginx.conf                     # Nginx SPA config
│   ├── src/
│   │   ├── auth/                      # Authority Login page
│   │   ├── chief-warden/              # Warden Allotment, Device Management
│   │   ├── warden/                    # Attendant Allotment, Leave Approvals
│   │   ├── attendant/                 # Local Outpass Pending/Approved/Rejected Queues
│   │   └── utils/                     # TanStack Query Client, API helpers
│   └── package.json
│
└── hostel-guard/                      # Offline-First Guard Station
    ├── README.md                      # Guard Terminal Documentation
    ├── Dockerfile                     # Nginx production container
    ├── nginx.conf                     # Nginx SPA config
    ├── src/
    │   ├── guard/
    │   │   ├── db/                    # Dexie.js IndexedDB schema & queries
    │   │   ├── sync/                  # Delta sync engine & network state hooks
    │   │   ├── verification/          # Hardware fingerprint gatekeeper
    │   │   ├── BarcodeScanner.jsx     # Camera QR/Barcode scanner
    │   │   ├── Dashboard.jsx          # Main Gate scanning & quick verify
    │   │   ├── HostelDashboard.jsx    # Hostel Gate scanning station
    │   │   └── DayScholar.jsx         # Day scholar movement logging
    │   └── utils/                     # Fingerprint generator & API client
    └── package.json
```

---

## 🚀 Monorepo Setup & Local Development

### Prerequisites

- **Node.js**: `v20.x` or higher (tested on Node.js 20 LTS & Node.js 24)
- **npm**: `v10.x` or higher
- **PostgreSQL**: `v14.x` or higher (local instance or cloud database such as Neon)
- **Git**: Installed and configured

---

### Quick Start

#### 1. Clone Repository & Setup Database

```bash
git clone <repository-url>
cd nith
```

Create a PostgreSQL database (e.g. `nith_hostel_db`) and execute the initial schema:

```bash
cd hostel-backend
# Set up .env (refer to Environment Configuration section below)
npm install
npm run db:migrate
node scripts/seed-hostels.js
node scripts/seed-staff.js
```

#### 2. Start Backend API Service

```bash
cd hostel-backend
npm run dev
# Server running at http://localhost:4000
```

#### 3. Start Frontend Applications (in separate terminal windows)

**Student Portal (`hostel-frontend`):**
```bash
cd hostel-frontend
npm install
npm run dev
# Running at http://localhost:5173
```

**Authority Portal (`hostel-authority`):**
```bash
cd hostel-authority
npm install
npm run dev
# Running at http://localhost:5174
```

**Guard Terminal (`hostel-guard`):**
```bash
cd hostel-guard
npm install
npm run dev
# Running at http://localhost:5175
```

---

### Port Allocation Matrix

| Service | Dev Port | Prod Port / Default | Description |
| :--- | :--- | :--- | :--- |
| **`hostel-backend`** | `4000` | `5000` / `PORT` | Express REST API server |
| **`hostel-frontend`** | `5173` | `80` (Docker) | Student interface |
| **`hostel-authority`** | `5174` | `80` (Docker) | Chief Warden / Warden / Attendant interface |
| **`hostel-guard`** | `5175` | `80` (Docker) | Main & Hostel Guard scanning station |

---

## ⚙️ Environment Configuration Matrix

### Backend (`hostel-backend/.env`)

```env
# Server Configuration
PORT=4000
NODE_ENV=development

# Database Connection (PostgreSQL)
DATABASE_URL=postgresql://postgres:password@localhost:5432/nith_hostel_db
# Or individual DB parameters:
DB_USER=postgres
DB_PASSWORD=password
DB_HOST=localhost
DB_PORT=5432
DB_NAME=nith_hostel_db

# Security & Tokens
JWT_SECRET=super_secret_jwt_access_token_key_change_in_production
JWT_REFRESH_SECRET=super_secret_jwt_refresh_token_key_change_in_production
ACCESS_TOKEN_EXPIRY=15m
REFRESH_TOKEN_EXPIRY=7d

# Mailgun API (For Student Email OTP)
MAILGUN_API_KEY=key-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
MAILGUN_DOMAIN=mg.nith.ac.in

# CORS & Client Origins (Comma separated)
FRONTEND_URL=http://localhost:5173
AUTHORITY_URL=http://localhost:5174
GUARD_URL=http://localhost:5175
```

### Frontends (`.env` in `hostel-frontend`, `hostel-authority`, `hostel-guard`)

```env
# API Gateway Target
VITE_API_URL=http://localhost:4000/api
```

---

## 🐳 Docker Deployment

Each component includes a production-ready `Dockerfile` and optimized `nginx.conf` (for web applications) with gzip compression and React Router SPA fallback.

### Building & Running Backend Container

```bash
cd hostel-backend
docker build -t nith-hostel-backend .
docker run -d -p 4000:5000 --env-file .env --name nith-backend nith-hostel-backend
```

### Building & Running Frontend Containers

```bash
# Student Portal
cd hostel-frontend
docker build -t nith-hostel-frontend .
docker run -d -p 5173:80 --name nith-frontend nith-hostel-frontend

# Authority Portal
cd hostel-authority
docker build -t nith-hostel-authority .
docker run -d -p 5174:80 --name nith-authority nith-hostel-authority

# Guard Terminal
cd hostel-guard
docker build -t nith-hostel-guard .
docker run -d -p 5175:80 --name nith-guard nith-hostel-guard
```

---

## 🔒 Security & Compliance

- **Authentication & RBAC:** Dual-token strategy with short-lived JWT access tokens and secure, HTTP-only refresh cookies. Role verification enforced on every sensitive endpoint.
- **Hardware Binding:** Guard terminals compute persistent browser and hardware hashes via canvas rendering and WebGL signatures. Device activation requires Chief Warden cryptographic approval.
- **Timing-Safe Operations:** Activation codes and cryptographic tokens are validated using `crypto.timingSafeEqual` to prevent side-channel and timing attacks.
- **DDoS & Brute Force Prevention:** Configured with `express-rate-limit` to restrict authentication and outpass spamming.
- **HTTP Hardening:** Security headers managed by `helmet` and strict CORS whitelisting preventing unauthorized cross-origin requests.

---

## 👥 Authors & Maintainers

Developed for **National Institute of Technology Hamirpur (NITH)**.  
For bug reports, security disclosures, or feature requests, please open an issue in the respective repository directory.
