// email-generator.js - Enhanced untuk OTP dan email verification

const sqlite3 = require('sqlite3').verbose();
const { v4: uuidv4 } = require('uuid');

const db = new sqlite3.Database('./emails.db');

// Template email khusus untuk OTP dan verification
const otpEmailTemplates = [
    {
        type: 'otp_verification',
        subjects: [
            'Your Verification Code',
            'OTP Code for Account Verification',
            'Security Code Required',
            'Confirm Your Email Address'
        ],
        getContent: (otp) => `Your verification code is: ${otp}

This code will expire in 10 minutes.

If you didn't request this code, please ignore this email.`,
        getHtmlContent: (otp) => `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
    <div style="background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); padding: 30px; text-align: center; border-radius: 10px 10px 0 0;">
        <h1 style="color: white; margin: 0; font-size: 24px;">Verification Code</h1>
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
</div>`,
        senders: [
            'noreply@verification.com',
            'security@platform.com',
            'auth@service.com',
            'verify@app.com'
        ]
    },
    {
        type: 'password_reset',
        subjects: [
            'Reset Your Password',
            'Password Reset Request',
            'Security Alert: Password Reset',
            'Confirm Password Change'
        ],
        getContent: (otp) => `You requested a password reset.

Your reset code is: ${otp}

This code will expire in 15 minutes.

If you didn't request this, please contact support immediately.`,
        getHtmlContent: (otp) => `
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
</div>`,
        senders: [
            'security@platform.com',
            'noreply@auth.com',
            'support@service.com',
            'reset@app.com'
        ]
    },
    {
        type: 'login_verification',
        subjects: [
            'New Login Detected',
            'Verify Your Login',
            'Login Confirmation Required',
            'Security Code for Login'
        ],
        getContent: (otp) => `We detected a new login to your account.

Please use this code to confirm it's you: ${otp}

Location: Unknown
Time: ${new Date().toLocaleString()}

This code expires in 5 minutes.`,
        getHtmlContent: (otp) => `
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
</div>`,
        senders: [
            'security@platform.com',
            'login@service.com',
            'noreply@auth.com',
            'verify@app.com'
        ]
    }
];

// Regular email templates (existing)
const regularEmailTemplates = [
    {
        type: 'welcome',
        subjects: [
            'Welcome to Our Service!',
            'Account Created Successfully',
            'Getting Started Guide',
            'Welcome Aboard!'
        ],
        contents: [
            'Welcome! Your account has been created successfully. Get started by exploring our features.',
            'Thank you for joining us! Here\'s everything you need to know to get started.',
            'Welcome to our platform! We\'re excited to have you on board.',
            'Your journey starts here! Welcome to our community.'
        ],
        senders: [
            'welcome@company.com',
            'noreply@service.com',
            'support@platform.com',
            'hello@startup.com'
        ]
    },
    {
        type: 'notification',
        subjects: [
            'Your Order Has Been Shipped',
            'Payment Received - Thank You!',
            'Project Update: Task Completed',
            'Reminder: Meeting Tomorrow'
        ],
        contents: [
            'Great news! Your order #12345 has been shipped and is on its way to you.',
            'We\'ve received your payment of $99.99. Thank you for your purchase!',
            'Your project "Website Redesign" has been updated. Task "Homepage Design" is now complete.',
            'Don\'t forget about our meeting tomorrow at 2 PM. See you there!'
        ],
        senders: [
            'orders@shop.com',
            'billing@service.com',
            'notifications@project.com',
            'calendar@office.com'
        ]
    }
];

// Domain list untuk generate email addresses
const domains = [
    'ttoko-home-ai.fun',
    'example.com',
    'testmail.com',
    'demo.email',
    'tempmail.org'
];

// Username prefixes
const usernamePrefixes = [
    'user', 'demo', 'test', 'admin', 'support', 'hello', 'info', 'contact',
    'sales', 'marketing', 'dev', 'designer', 'manager', 'secure', 'private'
];

function getRandomItem(array) {
    return array[Math.floor(Math.random() * array.length)];
}

function generateEmailAddress() {
    const prefix = getRandomItem(usernamePrefixes);
    const number = Math.floor(Math.random() * 1000);
    const domain = getRandomItem(domains);
    return `${prefix}${number}@${domain}`;
}

function generateOTP() {
    return Math.floor(100000 + Math.random() * 900000).toString(); // 6 digit OTP
}

function generatePin() {
    return Math.floor(1000 + Math.random() * 9000).toString(); // 4 digit PIN
}

function generateOTPEmail() {
    const template = getRandomItem(otpEmailTemplates);
    const subject = getRandomItem(template.subjects);
    const sender = getRandomItem(template.senders);
    const recipient = generateEmailAddress();
    const otp = generateOTP();
    
    const email = {
        id: uuidv4(),
        to_address: recipient.toLowerCase(),
        from_address: sender,
        subject: subject,
        text_content: template.getContent(otp),
        html_content: template.getHtmlContent(otp),
        pin: null, // OTP emails don't need PIN protection
        received_at: new Date().toISOString(),
        email_type: 'otp'
    };
    
    return email;
}

function generateRegularEmail() {
    const template = getRandomItem(regularEmailTemplates);
    const subject = getRandomItem(template.subjects);
    const content = getRandomItem(template.contents);
    const sender = getRandomItem(template.senders);
    const recipient = generateEmailAddress();
    
    const email = {
        id: uuidv4(),
        to_address: recipient.toLowerCase(),
        from_address: sender,
        subject: subject,
        text_content: content,
        html_content: `<div style="font-family: Arial, sans-serif; padding: 20px;">
            <h2 style="color: #333;">${subject}</h2>
            <p style="color: #666; line-height: 1.6;">${content}</p>
            <hr style="border: 1px solid #eee; margin: 20px 0;">
            <p style="color: #999; font-size: 12px;">
                This is a simulated email for testing purposes.
                <br>Sent to: ${recipient}
                <br>From: ${sender}
            </p>
        </div>`,
        pin: Math.random() > 0.7 ? generatePin() : null, // 30% chance of PIN
        received_at: new Date().toISOString(),
        email_type: 'regular'
    };
    
    return email;
}

function saveEmailToDB(email) {
    return new Promise((resolve, reject) => {
        db.run(
            `INSERT INTO emails (id, to_address, from_address, subject, text_content, html_content, pin, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [email.id, email.to_address, email.from_address, email.subject, 
             email.text_content, email.html_content, email.pin, email.received_at],
            function(err) {
                if (err) {
                    reject(err);
                } else {
                    resolve(email);
                }
            }
        );
    });
}

async function generateAndSaveOTPEmail() {
    try {
        const email = generateOTPEmail();
        await saveEmailToDB(email);
        
        console.log(`🔐 OTP Email generated:`);
        console.log(`   To: ${email.to_address}`);
        console.log(`   From: ${email.from_address}`);
        console.log(`   Subject: ${email.subject}`);
        console.log(`   Type: OTP Verification`);
        console.log(`   Time: ${new Date().toLocaleString()}`);
        console.log('');
        
        return email;
    } catch (error) {
        console.error('Error generating OTP email:', error);
    }
}

async function generateAndSaveEmail() {
    try {
        // 40% chance untuk OTP email, 60% untuk regular email
        const email = Math.random() < 0.4 ? generateOTPEmail() : generateRegularEmail();
        await saveEmailToDB(email);
        
        console.log(`📧 Email generated:`);
        console.log(`   To: ${email.to_address}`);
        console.log(`   From: ${email.from_address}`);
        console.log(`   Subject: ${email.subject}`);
        console.log(`   Type: ${email.email_type}`);
        if (email.pin) {
            console.log(`   🔐 PIN: ${email.pin}`);
        }
        console.log(`   Time: ${new Date().toLocaleString()}`);
        console.log('');
        
        return email;
    } catch (error) {
        console.error('Error generating email:', error);
    }
}

async function generateBulkEmails(count = 5) {
    console.log(`🚀 Generating ${count} test emails (including OTP emails)...`);
    console.log('');
    
    for (let i = 0; i < count; i++) {
        await generateAndSaveEmail();
        // Random delay between emails (0.5-2 seconds)
        await new Promise(resolve => setTimeout(resolve, 500 + Math.random() * 1500));
    }
    
    console.log(`✅ Generated ${count} emails successfully!`);
}

async function generateBulkOTPEmails(count = 3) {
    console.log(`🔐 Generating ${count} OTP emails...`);
    console.log('');
    
    for (let i = 0; i < count; i++) {
        await generateAndSaveOTPEmail();
        // Random delay between emails
        await new Promise(resolve => setTimeout(resolve, 500 + Math.random() * 1000));
    }
    
    console.log(`✅ Generated ${count} OTP emails successfully!`);
}

// Auto-generate emails every 30 seconds
function startAutoGeneration() {
    console.log('🔄 Starting auto email generation...');
    console.log('   New emails (including OTP) will be generated every 30 seconds');
    console.log('   Press Ctrl+C to stop');
    console.log('');
    
    // Generate initial batch
    generateBulkEmails(3);
    
    // Continue generating every 30 seconds
    setInterval(() => {
        generateAndSaveEmail();
    }, 30000);
}

// Export functions
module.exports = {
    generateOTPEmail,
    generateRegularEmail,
    generateAndSaveEmail,
    generateAndSaveOTPEmail,
    generateBulkEmails,
    generateBulkOTPEmails,
    startAutoGeneration
};

// If run directly
if (require.main === module) {
    const args = process.argv.slice(2);
    
    if (args[0] === 'bulk') {
        const count = parseInt(args[1]) || 10;
        generateBulkEmails(count);
    } else if (args[0] === 'otp') {
        const count = parseInt(args[1]) || 5;
        generateBulkOTPEmails(count);
    } else if (args[0] === 'auto') {
        startAutoGeneration();
    } else {
        generateAndSaveEmail();
    }
}