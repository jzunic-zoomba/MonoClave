## Environment Configuration

This project requires secret keys to be provided via environment variables. These are used for secure hashing and **must be set before running the application**.

### 1. Create a `.env` file

In the root of the project, create a file named:

```
.env
```

### 2. Add the following variables

```env
VAULT_ID_HMAC_KEY=your_base64_encoded_key_here
AUTH_HMAC_KEY=your_base64_encoded_key_here
```

### 3. Generate secure keys

You can generate valid Base64 keys using the following command:

```bash
openssl rand -base64 32
```

Run this twice, once for each variable.

---

## 🐳 Docker Setup with `.env`

Docker Compose will automatically load variables from `.env`.

### Build and run:

```bash
docker compose up --build
```

---

## Verifying It Works

If the keys are missing or invalid, the app will fail with:

```
VAULT_ID_HMAC_KEY not set
```

or

```
AUTH_HMAC_KEY not set
```

---


### Viewing the frontend after setting up locally

[Open MonoClave Frontend (HTTPS)](https://localhost)

---

### Accessing public instance of main branch

[Access MonoClave](https://monoclave-latest.onrender.com/)

---