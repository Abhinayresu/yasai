# backend/email_service.py
import smtplib
import random
import string
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from .config import Config
from database.models import OTPVerification

class EmailService:
    """Email sending service for OTP and notifications"""
    
    @staticmethod
    def generate_otp(length=6):
        """Generate numeric OTP"""
        return ''.join(random.choices(string.digits, k=length))
    
    @staticmethod
    def send_email(to_email, subject, html_content):
        """Send email via SMTP"""
        try:
            msg = MIMEMultipart('alternative')
            msg['Subject'] = subject
            msg['From'] = Config.EMAIL_FROM
            msg['To'] = to_email
            
            part = MIMEText(html_content, 'html')
            msg.attach(part)
            
            with smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT) as server:
                server.starttls()
                server.login(Config.SMTP_USERNAME, Config.SMTP_PASSWORD)
                server.sendmail(Config.EMAIL_FROM, to_email, msg.as_string())
            
            return True
        except Exception as e:
            print(f"Email sending failed: {e}")
            return False
    
    @staticmethod
    def send_otp_email(email):
        """Generate and send OTP for email verification"""
        otp = EmailService.generate_otp()
        
        # Store OTP in database
        OTPVerification.create(email, otp)
        
        # HTML email template
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{
                    font-family: 'Inter', Arial, sans-serif;
                    background-color: #f8f9fa;
                    margin: 0;
                    padding: 0;
                }}
                .container {{
                    max-width: 600px;
                    margin: 0 auto;
                    background-color: #ffffff;
                    border-radius: 12px;
                    box-shadow: 0 5px 15px rgba(0,0,0,0.05);
                }}
                .header {{
                    background: linear-gradient(to right, #ef4f5f, #d63d4d);
                    padding: 30px;
                    text-align: center;
                    border-radius: 12px 12px 0 0;
                }}
                .logo {{
                    color: white;
                    font-size: 24px;
                    font-weight: 800;
                    letter-spacing: -0.5px;
                }}
                .logo-sub {{
                    color: rgba(255,255,255,0.9);
                    font-size: 10px;
                    margin-top: 2px;
                }}
                .content {{
                    padding: 40px 30px;
                }}
                .otp-code {{
                    background: #fff5f6;
                    border: 2px dashed #ef4f5f;
                    padding: 20px;
                    text-align: center;
                    font-size: 36px;
                    font-weight: 700;
                    letter-spacing: 10px;
                    color: #ef4f5f;
                    border-radius: 8px;
                    margin: 30px 0;
                }}
                .footer {{
                    background-color: #f4f6fb;
                    padding: 20px;
                    text-align: center;
                    color: #666;
                    font-size: 12px;
                    border-radius: 0 0 12px 12px;
                }}
                .button {{
                    display: inline-block;
                    padding: 12px 24px;
                    background-color: #ef4f5f;
                    color: white;
                    text-decoration: none;
                    border-radius: 6px;
                    font-weight: 600;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <div class="logo">Yasai</div>
                    <div class="logo-sub">to farmers</div>
                </div>
                <div class="content">
                    <h1 style="margin-top:0; color:#1c1c1c;">Email Verification</h1>
                    <p style="color:#666; line-height:1.6;">Your verification code for Yasai is:</p>
                    
                    <div class="otp-code">{otp}</div>
                    
                    <p style="color:#666;">This code will expire in <strong>10 minutes</strong>.</p>
                    <p style="color:#666;">If you didn't request this code, please ignore this email.</p>
                    
                    <hr style="border:1px solid #eaeaea; margin:30px 0;">
                    
                    <p style="color:#666; font-size:14px;">
                        Need help? Contact us at 
                        <a href="mailto:support@Yasai.com" style="color:#ef4f5f; text-decoration:none;">
                            support@Yasai.com
                        </a>
                    </p>
                </div>
                <div class="footer">
                    <p>Copyright © Yasai All Rights Reserved</p>
                    <p>License No. 10020064002537</p>
                </div>
            </div>
        </body>
        </html>
        """
        
        return EmailService.send_email(
            email,
            "Yasai - Email Verification Code",
            html_content
        )
    
    @staticmethod
    def send_welcome_email(email, username):
        """Send welcome email after successful registration"""
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: 'Inter', Arial, sans-serif; }}
                .container {{ max-width: 600px; margin: 0 auto; }}
                .header {{ background: linear-gradient(to right, #ef4f5f, #d63d4d); padding: 30px; text-align: center; }}
                .content {{ padding: 40px 30px; background: white; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <div style="color:white; font-size:24px; font-weight:800;">Yasai</div>
                </div>
                <div class="content">
                    <h1 style="color:#1c1c1c;">Welcome to Yasai, {username}!</h1>
                    <p style="color:#666;">Your account has been successfully created.</p>
                    <p style="color:#666;">Start exploring fresh produce directly from farmers!</p>
                    <a href="http://localhost:5000" style="display:inline-block; padding:12px 24px; background:#ef4f5f; color:white; text-decoration:none; border-radius:6px;">
                        Start Shopping
                    </a>
                </div>
            </div>
        </body>
        </html>
        """
        
        return EmailService.send_email(
            email,
            "Welcome to Yasai!",
            html_content
        )
    
    @staticmethod
    def send_login_alert_email(email, username, ip_address, user_agent):
        """Send alert for new login from unrecognized device"""
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body {{ font-family: 'Inter', Arial, sans-serif; }}
                .container {{ max-width: 600px; margin: 0 auto; }}
                .alert {{ background: #fff5f6; border-left: 4px solid #ef4f5f; padding: 20px; margin: 20px 0; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h2>New Login Detected</h2>
                <p>Hello {username},</p>
                <p>A new login was detected on your Yasai account:</p>
                
                <div class="alert">
                    <p><strong>IP Address:</strong> {ip_address}</p>
                    <p><strong>Device:</strong> {user_agent}</p>
                    <p><strong>Time:</strong> [current_time]</p>
                </div>
                
                <p>If this was you, you can ignore this email.</p>
                <p>If you don't recognize this activity, please change your password immediately.</p>
                
                <a href="http://localhost:5000/security" style="display:inline-block; padding:12px 24px; background:#ef4f5f; color:white; text-decoration:none; border-radius:6px;">
                    Secure Your Account
                </a>
            </div>
        </body>
        </html>
        """
        
        return EmailService.send_email(
            email,
            "🔐 New Login to Your Yasai Account",
            html_content
        )
