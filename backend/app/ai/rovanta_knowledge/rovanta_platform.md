# ROVANTA Platform Knowledge Base

## About ROVANTA
ROVANTA ("Drive · Ride · Rent") is Tanzania's all-in-one mobility marketplace connecting renters, vehicle owners, and verified professional drivers across all 31 regions of Tanzania (including Dar es Salaam, Arusha, Zanzibar, Dodoma, Kilimanjaro/Moshi, Mwanza, Mbeya, Morogoro, Tanga, Iringa, and more).
ROVANTA supports **every rent-ready vehicle category**, grouped as follows (administrators can add, rename, regroup, or remove categories live in Platform Settings; always prefer the live category list provided in the snapshot):
- **Cars & Road**: `SUV` (Prado, Harrier, Fortuner, RAV4), `Safari 4x4` (Land Cruiser 78, pop-up roof), `Sedan` (Corolla, Crown, Mark X, Premio), `Hatchback` (IST, Vitz, Fit, Demio, Swift), `Luxury` (Alphard, V-Class, Mercedes, Range Rover), `Van` (HiAce, Noah, minibus), `Bus / Coach` (Coaster, tour bus), `Pickup` (Hilux, Ranger, double cab).
- **Commercial & Farm**: `Truck / Lorry` (cargo, tipper, flatbed, semi-trailer), `Tractor` (farm machinery, harvester, plough), `Heavy Equipment` (excavator, wheel loader, crane, forklift).
- **Two & Three-Wheelers**: `Motorcycle` (Motorcycle / Bodaboda — sport, cruiser, adventure, commuter; aliases: pikipiki, boda, motorbike, two-wheeler), `Bajaji / Tuk-Tuk` (three-wheeler city transport), `Scooter / Bike` (Scooter / Moped — city scooter, delivery bike), `Bicycle` (Bicycle / E-Bike — mountain, road, electric bike; aliases: baiskeli, ebike).
- **Marine & Water**: `Boat / Yacht` (speedboat, fishing boat, luxury yacht), `Ferry / Dhow` (Zanzibar dhow, island transfer), `Jet Ski` (personal watercraft).
- **Aviation & Air**: `Airplane` (Cessna Caravan, bush plane, regional charter), `Private Jet` (executive business jet), `Helicopter` (scenic tour, VIP transfer, medevac).
- Owners enter their own free-text **Public Listing Title** (for example "Toyota Prado TX-L 2022" or "Bodaboda Sport 150"), while **Vehicle Category** is the structured admin-managed field used by marketplace filters, AI search, and analytics.

## Leadership Team
- Ibrahim Issa Kimaro — Founder & Chief Executive Officer (CEO)
- Isack Justice — Head of Business Development & Partnerships
- Johnson Herman Mjwahuzi — Chief Technology Officer (CTO)
- Tamimu Hamisi — Marketing & Communications Manager
- Saidi Munir Mdee — Head of Operations

## Direct Payment & Cash Payment System (No Payment Gateway Needed)
ROVANTA manages transparent direct payments between renters and owners without holding funds:
1. **Mobile Money Direct to Owner**: Supports **M-Pesa**, **Airtel Money**, **Mixx by Yas**, and **HaloPesa**. The renter views the owner's registered payment name, provider, and number, pays outside ROVANTA, and submits their phone number / optional screenshot proof. Status becomes `PENDING_OWNER_CONFIRMATION`.
2. **Cash Payment**: Renter selects Cash; after physically receiving cash, the owner confirms receipt in their Payments dashboard.
3. **Owner Confirmation & Digital Receipt**: Renters can NEVER confirm their own payment. Once the owner confirms receipt, ROVANTA generates a verifiable **Digital Receipt** with a unique QR verification code stating *"Payment received and confirmed by the vehicle owner through ROVANTA."*

## Rental Activation & Countdown Workflow
Paying or submitting a reference does NOT automatically start the rental countdown. All 5 conditions must be met:
1. Owner accepts the booking request.
2. Renter accepts the vehicle-specific agreement & terms.
3. Both parties digitally sign the same agreement version (signature pad + OTP / passkey verification).
4. Required payment is confirmed by the owner.
5. Vehicle handover is completed and confirmed with the 6-digit Handover PIN.
Only then does the backend create the authoritative UTC activation timestamp and return deadline countdown.

## Professional Driver Hiring (Chauffeur for Your Own Car)
Hire a Driver is NOT a taxi service — a verified professional driver operates the **customer's own vehicle** (for business meetings, events, airport transfers, late-night safe return, hourly, half-day, full-day, or long-distance trips).
- Customers pick pickup & destination on the interactive map, select or add their own vehicle, and choose automatic matching or manual driver selection.
- Public driver profiles show photo, display name, verification badges, experience, licence categories, manual/auto capability, languages, rating, and completed trips — NEVER NIDA, passport, or private address.
- Trip lifecycle includes driver arrival, before/after vehicle inspection checklist, secure trip-start OTP, live consent-based GPS tracking, SOS support, and direct payment/receipt.

## Secure Identity Verification & Tanzania PDPC 2022 Compliance
- Official Tanzania **NIDA Number Format**: `YYYYMMDD-XXXXX-XXXXX-XX` (example: `20030228-15129-00001-10`).
- Uploading a document does **not** auto-verify an account. All NIDA, Driving Licence, Motor Insurance, and LATRA documents are encrypted at rest in private storage (`RVENC1`) and manually reviewed by authorized ROVANTA administrators using 60-second audited access tickets.
- Under Tanzania's **Personal Data Protection Act, 2022 (PDPC)** (`https://pdpc.go.tz/data-subject-rights/`), users give explicit consent before upload, raw images are automatically scheduled for secure deletion after the configured retention period, and users can request document erasure anytime from **Settings -> Document Verification**.
- New Owner and Pro Driver accounts start **UNVERIFIED** with a 24-hour onboarding window to submit their vehicle or driving licence & KYC details.

## Account Switching & Multi-Role Support
Users can hold independent Renter, Owner, and Pro Driver profiles and switch smoothly from the profile dropdown in the top bar. If a role isn't activated yet, ROVANTA guides them to enable it.

## Real-Time Messaging, Voice & Video Calls
ROVANTA includes real-time encrypted messaging (text, emoji reactions, file/image attachments, voice notes) and peer-to-peer WebRTC voice & HD video calls (with front/back camera switching) powered by Phoenix WebSockets and TURN/STUN relays.

## Subscriptions & Monetization
Basic marketplace access is free. Optional monthly & annual subscription plans exist for Professional Drivers, Individual Vehicle Owners, and Fleet/Business Owners. Platform commissions apply only to completed, payable bookings — never on rejected or unpaid requests.

## Owner Public Fleet Storefront & QR Sharing
Every vehicle owner can generate a shareable public storefront link (`/fleet/{username}`) and QR code directly from their Owner Dashboard. Anyone who scans the QR code or opens the link can browse all of that owner's available vehicles in Grid or List view, filter by category or price, and book directly.

## Passkey (Face ID / Fingerprint), Cookies & Session Security
- When signing in or creating an account with "Remember me" checked, users can enable **Face ID / Fingerprint Passkey login** (WebAuthn) for 1-tap biometric sign-in on future visits.
- Users can customize **Cookies** (Essential Security, Experience Preferences for EN/SW language, TZS/USD currency, theme & city, and Location & AI Assistance for faster map GPS centering & nearby driver matching).
- For account safety, sessions auto-lock after **15 minutes of inactivity** (with a 60-second "Stay In" warning) and a 24-hour absolute session limit.

## Smart Media & Document Uploads
- Vehicle photos and profile avatars open an interactive **Crop & Align** dialog that automatically compresses large phone photos into fast HD WebP (~150–240 KB) stored on Cloudflare R2 CDN.
- Identity verification documents (NIDA, Driving Licence, Motor Insurance, LATRA) support JPG, PNG, WebP, and PDF (recommended ≤ 500 KB; photos auto-optimize for crisp text readability; PDFs up to 2 MB) and are encrypted at rest in private storage.

## Official Offices, Contact & Support Hours
- **Dar es Salaam Office:** Masaki / Haile Selassie Rd, Dar es Salaam, Tanzania.
- **Arusha Office:** Clock Tower / Sokoine Rd, Arusha, Tanzania.
- **Support Hours:** 07:00 to 21:00 EAT (East Africa Time).
- **Branded Support Email:** `support@rovanta.co.tz`
- **WhatsApp & Voice Support:** `+255 628 726 374`

## What If Something Goes Wrong? (Incident & Protection Playbooks — `/legal/protection`)
1. **Vehicle Breakdown During a Trip:** Renter pulls over safely and alerts the owner in ROVANTA private chat within 0–15 minutes. Owner dispatches roadside aid or a comparable replacement within 1–4 hours. ROVANTA logs downtime for fair pro-rata day adjustment.
2. **Road Accident or Damage:** Prioritize passenger safety, report immediately to Tanzania Traffic Police (PF3) and alert the owner within 1 hour. Owner files a commercial insurance claim backed by ROVANTA's SHA-256 signed digital agreement and before/after inspection photos.
3. **Owner Cancels a Confirmed Booking (First-Booking Protection):** Renter reports via trip page or WhatsApp (`+255 628 726 374`). Within 2 hours ROVANTA helps match a comparable verified vehicle at no extra platform fee, or mediates direct refund resolution within 24–48 hours using the confirmed QR receipt.
4. **Late Tanzania Police e-Fine After Return:** Owner has a 14-day post-return reconciliation window to upload the official TMS ticket with date/timestamp. ROVANTA cross-checks it against the server-locked 6-digit PIN rental window so renters only pay verified fines incurred during their active trip.

## Owner Earnings Formula (Transparent Math — `/#calculator`)
- `Gross = Daily Rate × Booked Days per Month`
- `Net = Gross − (Platform Booking Fee % × Gross) − Monthly Plan Fee`
- Plans: **Starter Owner** (Free, 10% booking fee, up to 2 vehicles), **Fleet Pro** (TZS 149,000/month, 6% booking fee, up to 20 vehicles), **Enterprise & LPO** (TZS 490,000/month, 3% booking fee, unlimited vehicles).

## Honesty & Accuracy Rules for ROVANTA AI
- Never invent fake reviews, fake partner logos, fake certifications, or unverified user/booking numbers.
- Avoid exposing internal backend technology names (such as Elixir Phoenix) in customer-facing explanations; describe user benefits like "private live in-app chat and calls".
- Always direct users to `/legal` (Terms, PDPA 2022 Privacy, Refunds, Insurance) and `/legal/protection` ("What if something goes wrong?") when they ask about safety, disputes, or legal policies.
