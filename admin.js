document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('login-form');
    
    // Login Logic
    if (loginForm) {
        loginForm.addEventListener('submit', (e) => {
            e.preventDefault();
            const email = document.getElementById('email').value;
            const password = document.getElementById('password').value;
            
            // Simple mock validation for demonstration
            // In production, this would call your backend API
            if (email === 'admin@echomart.com' && password === 'admin123') {
                localStorage.setItem('echomart_admin_token', 'true');
                window.location.href = 'dashboard.html';
            } else {
                const msg = document.getElementById('login-message');
                msg.textContent = 'Invalid credentials. Try admin@echomart.com / admin123';
                msg.style.color = '#ff4757';
                msg.style.marginTop = '1rem';
            }
        });
    }

    // Dashboard Logic
    if (document.querySelector('.admin-wrapper')) {
        // Check auth
        if (!localStorage.getItem('echomart_admin_token')) {
            window.location.href = 'login.html';
            return;
        }

        // Logout
        document.getElementById('logout-btn').addEventListener('click', () => {
            localStorage.removeItem('echomart_admin_token');
            window.location.href = 'login.html';
        });

        // Mobile Sidebar Toggle
        const toggleBtn = document.getElementById('sidebar-toggle');
        const sidebar = document.querySelector('.sidebar');
        if (toggleBtn) {
            toggleBtn.addEventListener('click', () => sidebar.classList.toggle('open'));
        }
    }
});