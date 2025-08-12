// server.js - Enhanced dengan dukungan OTP dan email yang lebih baik

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const moment = require('moment');

const app = express();
const PORT = process.env.PORT || 3000;

// Database setup
const db = new sqlite3.Database('./emails.db');

// Middleware
app.use(helmet({
    contentSecurityPolicy: false
}));
app.use(cors({
    origin: true,
    credentials: true
}));
app.use(morgan('combined'));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(cookieParser());

// Session configuration
app.use(session({
    secret: process.env.SESSION_SECRET || 'ttoko-email-secret-key',
    resave: false,
    saveUninitialized: false,
    cookie: {
        secure: false, // Set true if using HTTPS
        httpOnly: true,
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
    }
}));

// Static files
app.use(express.static(path.join(__dirname, 'public')));

// Initialize database
function initDatabase() {
    db.serialize(() => {
        // Emails table dengan kolom tambahan
        db.run(`CREATE TABLE IF NOT EXISTS emails (
            id TEXT PRIMARY KEY,
            to_address TEXT NOT NULL,
            from_address TEXT NOT NULL,
            subject TEXT,
            text_content TEXT,
            html_content TEXT,
            received_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            pin TEXT,
            expires_at DATETIME,
            email_type TEXT DEFAULT 'regular',
            is_read INTEGER DEFAULT 0
        )`);

        // Settings table
        db.run(`CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )`);

        // Owner settings
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('owner_pin', ?);`, 
            [bcrypt.hashSync('admin123', 10)]);
        
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('site_title', 'RX TempMail - OTP Ready');`);
        
        // Default subscription expiry (1 year from now)
        const oneYearFromNow = new Date();
        oneYearFromNow.setFullYear(oneYearFromNow.getFullYear() + 1);
        db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES ('subscription_expires', ?);`, 
            [oneYearFromNow.toISOString()]);

        console.log('✅ Database initialized with OTP support');
    });
}

// Helper functions
function isSubscriptionExpired() {
    return new Promise((resolve, reject) => {
        db.get("SELECT value FROM settings WHERE key = 'subscription_expires'", (err, row) => {
            if (err) {
                reject(err);
                return;
            }
            
            if (!row) {
                resolve(false);
                return;
            }
            
            const expiryDate = new Date(row.value);
            const now = new Date();
            resolve(now > expiryDate);
        });
    });
}

function generateRandomPin() {
    return Math.floor(1000 + Math.random() * 9000).toString();
}

function generateOTP() {
    return Math.floor(100000 + Math.random() * 900000).toString();
}

function isValidEmail(email) {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
}

// Request logging middleware
app.use((req, res, next) => {
    console.log(`${req.method} ${req.path}`, req.body ? JSON.stringify(req.body).substring(0, 200) : '');
    next();
});

// Routes

// Serve main page
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// API: Get site title
app.get('/api/settings/title', async (req, res) => {
    try {
        const expired = await isSubscriptionExpired();
        if (expired) {
            return res.json({ expired: true });
        }

        db.get("SELECT value FROM settings WHERE key = 'site_title'", (err, row) => {
            if (err) {
                console.error('Error getting site title:', err);
                return res.status(500).json({ error: 'Database error' });
            }
            res.json({ title: row ? row.value : 'RX TempMail - OTP Ready' });
        });
    } catch (error) {
        console.error('Site title error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// API: Check if PIN is required for email
app.post('/api/check-pin-required', async (req, res) => {
    try {
        console.log('📧 Check PIN request body:', req.body);
        
        const expired = await isSubscriptionExpired();
        if (expired) {
            return res.json({ expired: true });
        }

        const { email } = req.body;

        // Validate email
        if (!email) {
            console.log('❌ No email provided');
            return res.status(400).json({ error: 'Email is required' });
        }

        if (typeof email !== 'string') {
            console.log('❌ Email is not a string:', typeof email);
            return res.status(400).json({ error: 'Email must be a string' });
        }

        if (!isValidEmail(email)) {
            console.log('❌ Invalid email format:', email);
            return res.status(400).json({ error: 'Invalid email address format' });
        }

        const emailLower = email.toLowerCase().trim();
        console.log('🔍 Checking PIN requirement for:', emailLower);

        // Check if there are any emails for this address
        db.get(
            "SELECT COUNT(*) as count FROM emails WHERE to_address = ?",
            [emailLower],
            (err, row) => {
                if (err) {
                    console.error('❌ Database error:', err);
                    return res.status(500).json({ error: 'Database error' });
                }

                const hasEmails = row && row.count > 0;
                console.log('📊 Has emails:', hasEmails, 'Count:', row ? row.count : 0);
                
                if (!hasEmails) {
                    console.log('✅ No emails found, no PIN required');
                    return res.json({ requiresPin: false });
                }

                // Check if any email has a PIN
                db.get(
                    "SELECT COUNT(*) as count FROM emails WHERE to_address = ? AND pin IS NOT NULL AND pin != ''",
                    [emailLower],
                    (err, row) => {
                        if (err) {
                            console.error('❌ Database error (PIN check):', err);
                            return res.status(500).json({ error: 'Database error' });
                        }
                        
                        const requiresPin = row && row.count > 0;
                        console.log('🔐 Requires PIN:', requiresPin, 'PIN count:', row ? row.count : 0);
                        
                        res.json({ requiresPin });
                    }
                );
            }
        );
    } catch (error) {
        console.error('❌ Check PIN error:', error);
        res.status(500).json({ error: 'Server error: ' + error.message });
    }
});

// API: Verify PIN
app.post('/api/verify-pin', async (req, res) => {
    try {
        console.log('🔐 PIN verification request:', req.body);
        
        const expired = await isSubscriptionExpired();
        if (expired) {
            return res.json({ expired: true });
        }

        const { email, pin } = req.body;

        if (!email || !pin) {
            console.log('❌ Missing email or PIN');
            return res.status(400).json({ error: 'Email and PIN are required' });
        }

        const emailLower = email.toLowerCase().trim();
        console.log('🔍 Verifying PIN for:', emailLower);

        // Verify PIN against any email for this address
        db.get(
            "SELECT * FROM emails WHERE to_address = ? AND pin = ? LIMIT 1",
            [emailLower, pin.toString()],
            (err, row) => {
                if (err) {
                    console.error('❌ Database error:', err);
                    return res.status(500).json({ error: 'Database error' });
                }

                if (!row) {
                    console.log('❌ Invalid PIN for:', emailLower);
                    return res.status(403).json({ error: 'Invalid PIN' });
                }

                // Set session as verified for this email
                req.session.verifiedEmails = req.session.verifiedEmails || {};
                req.session.verifiedEmails[emailLower] = true;

                console.log('✅ PIN verified for:', emailLower);
                res.json({ success: true });
            }
        );
    } catch (error) {
        console.error('❌ PIN verification error:', error);
        res.status(500).json({ error: 'Server error: ' + error.message });
    }
});

// API: Check session status
app.get('/api/session/status', (req, res) => {
    const { email } = req.query;
    
    if (!email) {
        return res.status(400).json({ error: 'Email is required' });
    }

    const emailLower = email.toLowerCase().trim();
    const isVerified = req.session.verifiedEmails && 
                      req.session.verifiedEmails[emailLower];

    console.log('🔍 Session status for:', emailLower, 'Verified:', !!isVerified);
    res.json({ isVerified: !!isVerified });
});

// API: Get emails for address
app.post('/api/emails', async (req, res) => {
    try {
        console.log('📬 Fetch emails request:', req.body);
        
        const expired = await isSubscriptionExpired();
        if (expired) {
            return res.json({ expired: true });
        }

        const { email } = req.body;

        if (!email || !isValidEmail(email)) {
            console.log('❌ Invalid email for fetch:', email);
            return res.status(400).json({ error: 'Invalid email address' });
        }

        const emailLower = email.toLowerCase().trim();
        console.log('🔍 Fetching emails for:', emailLower);

        // Check if PIN is required and session is verified
        db.get(
            "SELECT COUNT(*) as count FROM emails WHERE to_address = ? AND pin IS NOT NULL AND pin != ''",
            [emailLower],
            (err, row) => {
                if (err) {
                    console.error('❌ Database error:', err);
                    return res.status(500).json({ error: 'Database error' });
                }

                const requiresPin = row && row.count > 0;
                const isVerified = req.session.verifiedEmails && 
                                  req.session.verifiedEmails[emailLower];

                console.log('🔐 Requires PIN:', requiresPin, 'Is verified:', isVerified);

                if (requiresPin && !isVerified) {
                    console.log('❌ PIN required but not verified');
                    return res.status(403).json({ 
                        error: 'PIN required', 
                        requiresPin: true 
                    });
                }

                // Fetch emails with enhanced info
                db.all(
                    `SELECT id, to_address, from_address, subject, received_at, email_type,
                     (CASE WHEN html_content IS NOT NULL AND html_content != '' THEN 1 ELSE 0 END) as html_content,
                     (CASE WHEN pin IS NOT NULL AND pin != '' THEN 1 ELSE 0 END) as has_pin
                     FROM emails 
                     WHERE to_address = ? 
                     ORDER BY received_at DESC LIMIT 50`,
                    [emailLower],
                    (err, rows) => {
                        if (err) {
                            console.error('❌ Database error fetching emails:', err);
                            return res.status(500).json({ error: 'Database error' });
                        }
                        
                        console.log('✅ Found emails:', rows.length);
                        res.json(rows || []);
                    }
                );
            }
        );
    } catch (error) {
        console.error('❌ Fetch emails error:', error);
        res.status(500).json({ error: 'Server error: ' + error.message });
    }
});

// API: Get single email content
app.get('/api/email/:id', (req, res) => {
    const { id } = req.params;

    console.log('📧 Fetch single email:', id);

    if (!id) {
        return res.status(400).json({ error: 'Email ID is required' });
    }

    db.get(
        "SELECT * FROM emails WHERE id = ?",
        [id],
        (err, row) => {
            if (err) {
                console.error('❌ Database error:', err);
                return res.status(500).json({ error: 'Database error' });
            }

            if (!row) {
                console.log('❌ Email not found:', id);
                return res.status(404).json({ error: 'Email not found' });
            }

            // Mark as read
            db.run("UPDATE emails SET is_read = 1 WHERE id = ?", [id]);

            console.log('✅ Email found:', row.subject);
            res.json(row);
        }
    );
});

// API: Generate OTP email (untuk testing)
app.post('/api/generate-otp', async (req, res) => {
    try {
        const { email, type = 'verification' } = req.body;

        if (!email || !isValidEmail(email)) {
            return res.status(400).json({ error: 'Valid email address is required' });
        }

        const emailLower = email.toLowerCase().trim();
        const otp = generateOTP();
        
        // Generate OTP email content based on type
        let subject, textContent, htmlContent;
        
        switch (type) {
            case 'verification':
                subject = 'Your Verification Code';
                textContent = `Your verification code is: ${otp}\n\nThis code will expire in 10 minutes.\n\nIf you didn't request this code, please ignore this email.`;
                htmlContent = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
    <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; text-align: center; border-radius: 10px 10px 0 0;">
        <h1 style="color: white; margin: 0; font-size: 24px;">🔐 Verification Code</h1>
    </div>
    
    <div style="background: white; padding: 30px; border-radius: 0 0 10px 10px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);">
        <p style="font-size: 16px; color: #333; margin-bottom: 20px;">Your verification code is:</p>
        
        <div style="background: #f8f9fa; border: 2px solid #e9ecef; border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0;">
            <span style="font-size: 32px; font-weight: bold; color: #495057; letter-spacing: 8px; font-family: 'Courier New', monospace;">${otp}</span>
        </div>
        
        <p style="font-size: 14px; color: #666; margin-top: 20px;">
            This code will expire in <strong>10 minutes</strong>.
        </p>
        
        <p style="font-size: 14px; color: #666;">
            If you didn't request this code, please ignore this email.
        </p>
        
        <hr style="border: none; border-top: 1px solid #eee; margin: 30px 0;">
        
        <p style="font-size: 12px; color: #999; text-align: center;">
            This is an automated message. Please do not reply to this email.
        </p>
    </div>
</div>`;
                break;
                
            case 'login':
                subject = 'Login Verification Code';
                textContent = `We detected a new login to your account.\n\nPlease use this code to confirm it's you: ${otp}\n\nLocation: Unknown\nTime: ${new Date().toLocaleString()}\n\nThis code expires in 5 minutes.`;
                htmlContent = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
    <div style="background: linear-gradient(135deg, #ffa726 0%, #fb8c00 100%); padding: 30px; text-align: center; border-radius: 10px 10px 0 0;">
        <h1 style="color: white; margin: 0; font-size: 24px;">🔐 Login Verification</h1>
    </div>
    
    <div style="background: white; padding: 30px; border-radius: 0 0 10px 10px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);">
        <p style="font-size: 16px; color: #333; margin-bottom: 20px;">We detected a new login to your account.</p>
        
        <div style="background: #f8f9fa; border-radius: 8px; padding: 15px; margin: 20px 0;">
            <p style="margin: 5px 0; color: #666;"><strong>Time:</strong> ${new Date().toLocaleString()}</p>
            <p style="margin: 5px 0; color: #666;"><strong>Location:</strong> Unknown</p>
        </div>
        
        <p style="font-size: 16px; color: #333; margin-bottom: 20px;">Please use this code to confirm it's you:</p>
        
        <div style="background: #fff8e1; border: 2px solid #ffcc02; border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0;">
            <span style="font-size: 32px; font-weight: bold; color: #e65100; letter-spacing: 8px; font-family: 'Courier New', monospace;">${otp}</span>
        </div>
        
        <p style="font-size: 14px; color: #666; margin-top: 20px;">
            This code will expire in <strong>5 minutes</strong>.
        </p>
        
        <hr style="border: none; border-top: 1px solid #eee; margin: 30px 0;">
        
        <p style="font-size: 12px; color: #999; text-align: center;">
            This is an automated security message. Please do not reply to this email.
        </p>
    </div>
</div>`;
                break;
                
            case 'password_reset':
                subject = 'Password Reset Code';
                textContent = `You requested a password reset.\n\nYour reset code is: ${otp}\n\nThis code will expire in 15 minutes.\n\nIf you didn't request this, please contact support immediately.`;
                htmlContent = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
    <div style="background: linear-gradient(135deg, #ff6b6b 0%, #ee5a24 100%); padding: 30px; text-align: center; border-radius: 10px 10px 0 0;">
        <h1 style="color: white; margin: 0; font-size: 24px;">🔒 Password Reset</h1>
    </div>
    
    <div style="background: white; padding: 30px; border-radius: 0 0 10px 10px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);">
        <p style="font-size: 16px; color: #333; margin-bottom: 20px;">You requested a password reset for your account.</p>
        
        <p style="font-size: 16px; color: #333; margin-bottom: 20px;">Your reset code is:</p>
        
        <div style="background: #fff5f5; border: 2px solid #fed7d7; border-radius: 8px; padding: 20px; text-align: center; margin: 20px 0;">
            <span style="font-size: 32px; font-weight: bold; color: #c53030; letter-spacing: 8px; font-family: 'Courier New', monospace;">${otp}</span>
        </div>
        
        <p style="font-size: 14px; color: #666; margin-top: 20px;">
            This code will expire in <strong>15 minutes</strong>.
        </p>
        
        <div style="background: #fef2f2; border-left: 4px solid #f56565; padding: 15px; margin: 20px 0;">
            <p style="font-size: 14px; color: #c53030; margin: 0;">
                ⚠️ If you didn't request this password reset, please contact our support team immediately.
            </p>
        </div>
        
        <hr style="border: none; border-top: 1px solid #eee; margin: 30px 0;">
        
        <p style="font-size: 12px; color: #999; text-align: center;">
            This is an automated security message. Please do not reply to this email.
        </p>
    </div>
</div>`;
                break;
                
            default:
                subject = 'Your OTP Code';
                textContent = `Your OTP code is: ${otp}`;
                htmlContent = `<div style="font-family: Arial, sans-serif; padding: 20px;"><h2>Your OTP Code</h2><p style="font-size: 24px; font-weight: bold;">${otp}</p></div>`;
        }

        const emailData = {
            id: uuidv4(),
            to_address: emailLower,
            from_address: 'noreply@verification.com',
            subject: subject,
            text_content: textContent,
            html_content: htmlContent,
            pin: null, // OTP emails don't need PIN protection
            received_at: new Date().toISOString(),
            email_type: 'otp'
        };

        // Save to database
        db.run(
            `INSERT INTO emails (id, to_address, from_address, subject, text_content, html_content, pin, received_at, email_type)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [emailData.id, emailData.to_address, emailData.from_address, emailData.subject,
             emailData.text_content, emailData.html_content, emailData.pin, emailData.received_at, emailData.email_type],
            function(err) {
                if (err) {
                    console.error('❌ Error saving OTP email:', err);
                    return res.status(500).json({ error: 'Failed to generate OTP email' });
                }
                
                console.log('✅ OTP email generated:', otp, 'for', emailLower);
                res.json({ 
                    success: true, 
                    email_id: emailData.id,
                    to_address: emailData.to_address,
                    otp: otp // For testing purposes only
                });
            }
        );

    } catch (error) {
        console.error('❌ Generate OTP error:', error);
        res.status(500).json({ error: 'Server error: ' + error.message });
    }
});

// Owner login
app.post('/owner/login', async (req, res) => {
    try {
        console.log('👑 Owner login attempt');
        const { pin } = req.body;

        if (!pin) {
            return res.status(400).json({ error: 'PIN is required' });
        }

        db.get("SELECT value FROM settings WHERE key = 'owner_pin'", async (err, row) => {
            if (err) {
                console.error('❌ Database error:', err);
                return res.status(500).json({ error: 'Database error' });
            }

            if (!row) {
                console.error('❌ Owner PIN not set');
                return res.status(500).json({ error: 'Owner PIN not set' });
            }

            const isValid = await bcrypt.compare(pin, row.value);
            
            if (!isValid) {
                console.log('❌ Invalid owner PIN');
                return res.status(403).json({ error: 'Invalid PIN' });
            }

            req.session.isOwner = true;
            console.log('✅ Owner logged in successfully');
            res.json({ success: true });
        });
    } catch (error) {
        console.error('❌ Owner login error:', error);
        res.status(500).json({ error: 'Server error: ' + error.message });
    }
});

// Owner middleware
function requireOwner(req, res, next) {
    if (!req.session.isOwner) {
        console.log('❌ Owner access required');
        return res.status(403).json({ error: 'Owner access required' });
    }
    next();
}

// Dashboard (owner only)
app.get('/dashboard', requireOwner, (req, res) => {
    res.send(`
        <!DOCTYPE html>
        <html>
        <head>
            <title>RX TempMail Dashboard - OTP Ready</title>
            <link href="https://cdn.jsdelivr.net/npm/tailwindcss@2.2.19/dist/tailwind.min.css" rel="stylesheet">
            <style>
                body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif; }
            </style>
        </head>
        <body class="bg-gray-900 text-white min-h-screen">
            <div class="container mx-auto p-8">
                <div class="flex justify-between items-center mb-8">
                    <h1 class="text-3xl font-bold">📧 RX TempMail Dashboard</h1>
                    <div class="space-x-4">
                        <button onclick="generateTestEmails()" class="bg-blue-600 hover:bg-blue-700 px-4 py-2 rounded">
                            🚀 Generate Test Emails
                        </button>
                        <button onclick="generateOTPEmails()" class="bg-green-600 hover:bg-green-700 px-4 py-2 rounded">
                            🔐 Generate OTP Emails
                        </button>
                        <a href="/owner/logout" class="bg-red-600 hover:bg-red-700 px-4 py-2 rounded inline-block">
                            🚪 Logout
                        </a>
                    </div>
                </div>
                
                <div class="grid md:grid-cols-3 gap-6 mb-8">
                    <div class="bg-gray-800 p-6 rounded-lg">
                        <h2 class="text-xl font-semibold mb-4">📝 Add Test Email</h2>
                        <form id="add-email-form" class="space-y-4">
                            <input type="email" id="to_address" placeholder="To Address (e.g., user123@ttoko-home-ai.fun)" required
                                   class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                            <input type="email" id="from_address" placeholder="From Address (e.g., support@company.com)" required
                                   class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                            <input type="text" id="subject" placeholder="Subject" required
                                   class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                            <textarea id="content" placeholder="Email Content" rows="4" required
                                     class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white"></textarea>
                            <select id="email_type" class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                                <option value="regular">Regular Email</option>
                                <option value="otp">OTP Email</option>
                            </select>
                            <input type="text" id="pin" placeholder="PIN (optional - leave empty for no PIN)"
                                   class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                            <button type="submit" class="bg-green-600 hover:bg-green-700 px-6 py-3 rounded w-full">
                                ➕ Add Email
                            </button>
                        </form>
                    </div>
                    
                    <div class="bg-gray-800 p-6 rounded-lg">
                        <h2 class="text-xl font-semibold mb-4">🔐 Generate OTP</h2>
                        <form id="otp-form" class="space-y-4">
                            <input type="email" id="otp_email" placeholder="Email Address" required
                                   class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                            <select id="otp_type" class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                                <option value="verification">Email Verification</option>
                                <option value="login">Login Verification</option>
                                <option value="password_reset">Password Reset</option>
                            </select>
                            <button type="submit" class="bg-purple-600 hover:bg-purple-700 px-6 py-3 rounded w-full">
                                🔐 Generate OTP
                            </button>
                        </form>
                        
                        <div id="otp-result" class="mt-4 p-3 bg-gray-700 rounded hidden">
                            <p class="text-sm text-green-400">OTP Generated!</p>
                            <p class="text-lg font-bold" id="otp-code"></p>
                        </div>
                    </div>
                    
                    <div class="bg-gray-800 p-6 rounded-lg">
                        <h2 class="text-xl font-semibold mb-4">⚙️ Settings</h2>
                        <form id="settings-form" class="space-y-4">
                            <input type="text" id="site_title" placeholder="Site Title"
                                   class="w-full p-3 bg-gray-700 rounded border border-gray-600 text-white">
                            <button type="submit" class="bg-blue-600 hover:bg-blue-700 px-6 py-3 rounded w-full">
                                💾 Update Settings
                            </button>
                        </form>
                        
                        <div class="mt-6 space-y-2">
                            <div class="text-sm text-gray-400">
                                <p>🌐 <strong>Main Site:</strong> <a href="/" class="text-blue-400">http://localhost:3000</a></p>
                                <p>📊 <strong>Total Emails:</strong> <span id="email-count">Loading...</span></p>
                                <p>🔐 <strong>OTP Emails:</strong> <span id="otp-count">Loading...</span></p>
                            </div>
                        </div>
                    </div>
                </div>
                
                <div class="bg-gray-800 p-6 rounded-lg">
                    <h2 class="text-xl font-semibold mb-4">📊 Recent Emails</h2>
                    <div id="recent-emails" class="space-y-2">
                        Loading...
                    </div>
                </div>
            </div>
            
            <script>
                // Add email form
                document.getElementById('add-email-form').onsubmit = async (e) => {
                    e.preventDefault();
                    const formData = new FormData(e.target);
                    const data = Object.fromEntries(formData);
                    
                    try {
                        const response = await fetch('/owner/add-email', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(data)
                        });
                        
                        if (response.ok) {
                            alert('✅ Email added successfully');
                            e.target.reset();
                            loadRecentEmails();
                        } else {
                            const error = await response.json();
                            alert('❌ Failed to add email: ' + (error.error || 'Unknown error'));
                        }
                    } catch (error) {
                        alert('❌ Network error: ' + error.message);
                    }
                };

                // OTP generation form
                document.getElementById('otp-form').onsubmit = async (e) => {
                    e.preventDefault();
                    const formData = new FormData(e.target);
                    const data = Object.fromEntries(formData);
                    
                    try {
                        const response = await fetch('/api/generate-otp', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ email: data.otp_email, type: data.otp_type })
                        });
                        
                        if (response.ok) {
                            const result = await response.json();
                            document.getElementById('otp-result').classList.remove('hidden');
                            document.getElementById('otp-code').textContent = result.otp;
                            loadRecentEmails();
                            setTimeout(() => {
                                document.getElementById('otp-result').classList.add('hidden');
                            }, 5000);
                        } else {
                            const error = await response.json();
                            alert('❌ Failed to generate OTP: ' + (error.error || 'Unknown error'));
                        }
                    } catch (error) {
                        alert('❌ Network error: ' + error.message);
                    }
                };

                // Settings form
                document.getElementById('settings-form').onsubmit = async (e) => {
                    e.preventDefault();
                    const formData = new FormData(e.target);
                    const data = Object.fromEntries(formData);
                    
                    try {
                        const response = await fetch('/owner/update-settings', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(data)
                        });
                        
                        if (response.ok) {
                            alert('✅ Settings updated successfully');
                        } else {
                            alert('❌ Failed to update settings');
                        }
                    } catch (error) {
                        alert('❌ Network error: ' + error.message);
                    }
                };

                // Generate test emails
                async function generateTestEmails() {
                    try {
                        const response = await fetch('/owner/generate-bulk-emails', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ count: 5 })
                        });
                        
                        if (response.ok) {
                            alert('✅ Generated 5 test emails successfully!');
                            loadRecentEmails();
                        } else {
                            alert('❌ Failed to generate emails');
                        }
                    } catch (error) {
                        alert('❌ Network error: ' + error.message);
                    }
                }

                // Generate OTP emails
                async function generateOTPEmails() {
                    try {
                        const response = await fetch('/owner/generate-otp-emails', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ count: 3 })
                        });
                        
                        if (response.ok) {
                            alert('✅ Generated 3 OTP emails successfully!');
                            loadRecentEmails();
                        } else {
                            alert('❌ Failed to generate OTP emails');
                        }
                    } catch (error) {
                        alert('❌ Network error: ' + error.message);
                    }
                }

                // Load recent emails
                async function loadRecentEmails() {
                    try {
                        const response = await fetch('/owner/recent-emails');
                        const emails = await response.json();
                        
                        const container = document.getElementById('recent-emails');
                        const countElement = document.getElementById('email-count');
                        const otpCountElement = document.getElementById('otp-count');
                        
                        countElement.textContent = emails.length;
                        const otpCount = emails.filter(e => e.email_type === 'otp').length;
                        otpCountElement.textContent = otpCount;
                        
                        if (emails.length === 0) {
                            container.innerHTML = '<p class="text-gray-400">No emails yet</p>';
                            return;
                        }
                        
                        container.innerHTML = emails.map(email => \`
                            <div class="bg-gray-700 p-3 rounded border-l-4 \${email.email_type === 'otp' ? 'border-purple-500' : 'border-blue-500'}">
                                <div class="flex justify-between items-start">
                                    <div>
                                        <p class="font-medium">\${email.subject}</p>
                                        <p class="text-sm text-gray-400">To: \${email.to_address}</p>
                                        <p class="text-sm text-gray-400">From: \${email.from_address}</p>
                                    </div>
                                    <div class="text-right">
                                        <p class="text-xs text-gray-500">\${new Date(email.received_at).toLocaleString()}</p>
                                        <div class="flex gap-2 mt-1">
                                            \${email.email_type === 'otp' ? '<span class="bg-purple-600 text-xs px-2 py-1 rounded">🔐 OTP</span>' : ''}
                                            \${email.pin ? '<span class="bg-yellow-600 text-xs px-2 py-1 rounded">🔐 PIN</span>' : ''}
                                        </div>
                                    </div>
                                </div>
                            </div>
                        \`).join('');
                    } catch (error) {
                        document.getElementById('recent-emails').innerHTML = '<p class="text-red-400">Error loading emails</p>';
                    }
                }

                // Load current settings
                fetch('/owner/settings').then(r => r.json()).then(data => {
                    document.getElementById('site_title').value = data.site_title || '';
                }).catch(console.error);
                
                // Load recent emails on page load
                loadRecentEmails();
                
                // Auto-refresh every 30 seconds
                setInterval(loadRecentEmails, 30000);
            </script>
        </body>
        </html>
    `);
});

// Owner: Add test email
app.post('/owner/add-email', requireOwner, (req, res) => {
    const { to_address, from_address, subject, content, pin, email_type = 'regular' } = req.body;

    console.log('👑 Owner adding email:', { to_address, from_address, subject, email_type });

    if (!to_address || !from_address || !subject || !content) {
        return res.status(400).json({ error: 'All fields except PIN are required' });
    }

    const emailId = uuidv4();
    const emailPin = pin && pin.trim() ? pin.trim() : null;

    db.run(
        `INSERT INTO emails (id, to_address, from_address, subject, text_content, pin, received_at, email_type)
         VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)`,
        [emailId, to_address.toLowerCase(), from_address, subject, content, emailPin, email_type],
        function(err) {
            if (err) {
                console.error('❌ Error adding email:', err);
                return res.status(500).json({ error: 'Database error' });
            }
            console.log('✅ Email added successfully:', emailId);
            res.json({ success: true, id: emailId });
        }
    );
});

// Owner: Generate OTP emails
app.post('/owner/generate-otp-emails', requireOwner, async (req, res) => {
    try {
        const { count = 3 } = req.body;
        
        // Import email generator
        let emailGen;
        try {
            emailGen = require('./email-generator');
            await emailGen.generateBulkOTPEmails(count);
            res.json({ success: true, count, method: 'advanced' });
        } catch (error) {
            console.log('⚠️ Using built-in OTP generation');
            
            // Built-in OTP generation
            const otpTypes = ['verification', 'login', 'password_reset'];
            for (let i = 0; i < count; i++) {
                const emailId = uuidv4();
                const randomNum = Math.floor(Math.random() * 1000);
                const otpType = otpTypes[Math.floor(Math.random() * otpTypes.length)];
                const otp = generateOTP();
                
                await new Promise((resolve) => {
                    db.run(
                        `INSERT INTO emails (id, to_address, from_address, subject, text_content, html_content, pin, received_at, email_type)
                         VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), 'otp')`,
                        [
                            emailId,
                            `user${randomNum}@ttoko-home-ai.fun`,
                            'noreply@verification.com',
                            `Your ${otpType} Code`,
                            `Your ${otpType} code is: ${otp}`,
                            `<div style="font-family: Arial, sans-serif; padding: 20px;"><h2>Your ${otpType} Code</h2><p style="font-size: 24px; font-weight: bold; color: #333;">${otp}</p></div>`,
                            null
                        ],
                        () => resolve()
                    );
                });
            }
            
            res.json({ success: true, count, method: 'built-in' });
        }
    } catch (error) {
        console.error('❌ Error generating OTP emails:', error);
        res.status(500).json({ error: 'Failed to generate OTP emails: ' + error.message });
    }
});

// Owner: Get recent emails
app.get('/owner/recent-emails', requireOwner, (req, res) => {
    db.all(
        "SELECT * FROM emails ORDER BY received_at DESC LIMIT 30",
        (err, rows) => {
            if (err) {
                console.error('❌ Error fetching recent emails:', err);
                return res.status(500).json({ error: 'Database error' });
            }
            res.json(rows || []);
        }
    );
});

// Owner: Generate bulk emails
app.post('/owner/generate-bulk-emails', requireOwner, async (req, res) => {
    try {
        const { count = 5 } = req.body;
        
        // Import email generator
        let emailGen;
        try {
            emailGen = require('./email-generator');
            await emailGen.generateBulkEmails(count);
            res.json({ success: true, count, method: 'advanced' });
        } catch (error) {
            console.log('⚠️ Email generator not found, creating simple emails');
            
            // Simple email generation if generator file doesn't exist
            for (let i = 0; i < count; i++) {
                const emailId = uuidv4();
                const randomNum = Math.floor(Math.random() * 1000);
                const needsPin = Math.random() > 0.7; // 30% chance of PIN
                const isOTP = Math.random() > 0.6; // 40% chance of OTP
                
                let subject, content, emailType;
                if (isOTP) {
                    const otp = generateOTP();
                    subject = 'Your Verification Code';
                    content = `Your verification code is: ${otp}`;
                    emailType = 'otp';
                } else {
                    subject = `Test Email ${i + 1}`;
                    content = `This is test email content ${i + 1}. Generated automatically.`;
                    emailType = 'regular';
                }
                
                await new Promise((resolve) => {
                    db.run(
                        `INSERT INTO emails (id, to_address, from_address, subject, text_content, pin, received_at, email_type)
                         VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)`,
                        [
                            emailId,
                            `user${randomNum}@ttoko-home-ai.fun`,
                            `sender${randomNum}@company.com`,
                            subject,
                            content,
                            (needsPin && !isOTP) ? generateRandomPin() : null,
                            emailType
                        ],
                        () => resolve()
                    );
                });
            }
            
            res.json({ success: true, count, method: 'simple' });
        }
    } catch (error) {
        console.error('❌ Error generating bulk emails:', error);
        res.status(500).json({ error: 'Failed to generate emails: ' + error.message });
    }
});

// Owner: Get settings
app.get('/owner/settings', requireOwner, (req, res) => {
    db.all("SELECT key, value FROM settings", (err, rows) => {
        if (err) {
            console.error('❌ Error fetching settings:', err);
            return res.status(500).json({ error: 'Database error' });
        }
        
        const settings = {};
        (rows || []).forEach(row => {
            if (row.key !== 'owner_pin') { // Don't expose owner PIN
                settings[row.key] = row.value;
            }
        });
        
        res.json(settings);
    });
});

// Owner: Update settings
app.post('/owner/update-settings', requireOwner, (req, res) => {
    const { site_title } = req.body;

    if (site_title) {
        db.run(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('site_title', ?)",
            [site_title],
            (err) => {
                if (err) {
                    console.error('❌ Error updating settings:', err);
                    return res.status(500).json({ error: 'Database error' });
                }
                console.log('✅ Settings updated');
                res.json({ success: true });
            }
        );
    } else {
        res.json({ success: true });
    }
});

// Owner logout
app.get('/owner/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            console.error('❌ Logout error:', err);
            return res.status(500).json({ error: 'Logout failed' });
        }
        console.log('✅ Owner logged out');
        res.redirect('/');
    });
});

// API: Get email statistics
app.get('/api/stats', async (req, res) => {
    try {
        const expired = await isSubscriptionExpired();
        if (expired) {
            return res.json({ expired: true });
        }

        db.all(`
            SELECT 
                email_type,
                COUNT(*) as count,
                COUNT(CASE WHEN pin IS NOT NULL THEN 1 END) as pin_protected
            FROM emails 
            GROUP BY email_type
        `, (err, rows) => {
            if (err) {
                console.error('❌ Error fetching stats:', err);
                return res.status(500).json({ error: 'Database error' });
            }
            
            const stats = {
                total: 0,
                regular: 0,
                otp: 0,
                pin_protected: 0
            };
            
            rows.forEach(row => {
                stats.total += row.count;
                if (row.email_type === 'otp') {
                    stats.otp = row.count;
                } else {
                    stats.regular = row.count;
                }
                stats.pin_protected += row.pin_protected;
            });
            
            res.json(stats);
        });
    } catch (error) {
        console.error('❌ Stats error:', error);
        res.status(500).json({ error: 'Server error' });
    }
});

// Error handler
app.use((err, req, res, next) => {
    console.error('💥 Server error:', err.stack);
    res.status(500).json({ error: 'Something went wrong!' });
});

// 404 handler
app.use((req, res) => {
    console.log('❌ 404 Not found:', req.path);
    res.status(404).json({ error: 'Not found' });
});

// Initialize and start server
console.log('🚀 Starting RX TempMail Server with OTP Support...');
initDatabase();

app.listen(PORT, () => {
    console.log('\n✅ RX TempMail server running successfully!');
    console.log('📍 Server Details:');
    console.log(`   🌐 Main Site: http://localhost:${PORT}`);
    console.log(`   👑 Dashboard: http://localhost:${PORT}/dashboard`);
    console.log(`   🔑 Owner PIN: admin123`);
    console.log('\n📧 Features Available:');
    console.log('   ✅ Email search with PIN protection');
    console.log('   ✅ OTP email generation and viewing');
    console.log('   ✅ Auto-refresh functionality');
    console.log('   ✅ Owner dashboard for management');
    console.log('   ✅ Bulk email generation');
    console.log('   ✅ HTML & Text email support');
    console.log('   ✅ Real-time OTP code display');
    console.log('\n💡 Quick Start:');
    console.log('   1. Visit dashboard to add test emails');
    console.log('   2. Generate OTP emails for testing');
    console.log('   3. Use /api/generate-otp endpoint for OTP');
    console.log('   4. Search emails on main page');
    console.log('   5. Test PIN-protected emails');
    console.log('\n🔐 OTP API Usage:');
    console.log('   POST /api/generate-otp');
    console.log('   Body: {"email": "user@domain.com", "type": "verification"}');
    console.log('   Types: verification, login, password_reset');
    console.log('\n');
});

module.exports = app;