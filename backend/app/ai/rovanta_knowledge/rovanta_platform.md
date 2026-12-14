# ROVANTA Platform Knowledge Base

## About ROVANTA
ROVANTA ("Drive · Ride · Rent") is Tanzania's all-in-one mobility marketplace connecting renters, vehicle owners, and verified professional drivers across all 31 regions of Tanzania (including Dar es Salaam, Arusha, Zanzibar, Dodoma, Kilimanjaro/Moshi, Mwanza, Mbeya, Morogoro, Tanga, Iringa, and more).
ROVANTA supports **every rent-ready vehicle category**: Cars (SUV, Sedan, Hatchback, Luxury, 4x4, Safari), Commercial & Heavy (Truck, Pickup, Van, Bus, Tractor), Two-Wheelers (Motorcycle/Bodaboda, Scooter, Bicycle), Marine (Boat, Speedboat, Yacht), and Aviation (Private Jet, Charter Airplane, Helicopter).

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
