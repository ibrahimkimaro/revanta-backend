# MyRydeLink Multi-Tenant White-Label Website Builder & B2B Knowledge Base

## 1. Platform Identity
- Brand: **MyRydeLink** (*Every Ride. One Connection.*)
- Operating Region: All 27 regions of Tanzania (Dar es Salaam, Arusha, Zanzibar, Dodoma, Mwanza, Kilimanjaro, Mbeya, Tanga, Morogoro, etc.) plus COMESA East Africa cross-border where permitted by the vehicle owner.
- Payment Rails: Direct Mobile Money (**M-Pesa, Airtel Money, Mixx by Yas, HaloPesa**), Cash Direct, and Corporate LPO billing with verifiable QR receipts and SHA-256 OTP-signed rental agreements.

## 2. Multi-Tenant Business Ecosystem (Phase 1–4)
- Every registered fleet company, safari operator, hotel transport desk, or moving/cargo business gets an independent **Business Tenant** under `Owner Portal → Business & Team`.
- **Two Operating Modes**:
  1. **MyRydeLink Public Marketplace** (`marketplace_enabled = true`): Discoverable by renters on Web & Mobile.
  2. **Independent White-Label Business Platform** (`/b/<business-slug>`): Standalone branded storefront with zero competitor listings, synced to the same centralized 3-layer availability engine (confirmed bookings + owner blocked dates + 15-minute checkout holds).
- **Branded Customer Auth (`/b/<slug>/auth`)**:
  - Clean registration with **Full Name, Email, Phone Number, Password** + Email OTP verification.
  - Companies can configure self-registration rules, KYC prompts, and optional company OAuth/SSO under `Business & Team → Auth & Signup`.
- **6-Role Staff RBAC**: `OWNER`, `ADMIN`, `MANAGER`, `BOOKING_AGENT`, `FINANCE`, `STAFF`.
- **B2B & Partner API (`/b2b` & `/developers`)**:
  - Scoped SHA-256 hashed API keys (`mrl_live_...`), embeddable `<iframe>` booking widgets, and HMAC-signed lifecycle webhooks.

## 3. AI Full-Website Generator (7-Day Single Website Plan)
- **Pricing & Licensing**: Default **TZS 70,000 for a 7-day (1-week) subscription per single business website** (configurable by Admin in the Admin Panel).
- **Draft → Preview → Publish Workflow**:
  - Owners describe their business style, colors, language (English/Swahili), promotions, and target audience.
  - The AI generates a complete multi-section website draft: Template (`executive` / `safari` / `fleet`), Brand Colors, Top Promo Announcement Bar, Hero Headline & Subtitle, 4 Trust Stats, 3 Why-Choose-Us Highlights, 3 How-Booking-Works Steps, 3 Customer FAQs, About Us, Rental Terms, and Login/Register/Custom CTA Buttons.
  - The draft stays private until the owner reviews the preview and clicks **Publish Website Changes**.
- **Admin Multi-Provider Control**:
  - Super Admins control the active AI engine (**Google Gemini**, **OpenAI ChatGPT**, or **Anthropic Claude**), model name, pricing, duration, master enable switch, custom design knowledge, and per-business subscriptions directly from **Admin Panel → AI Website Builder**.
