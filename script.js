// Глобальні змінні
let currentStep = 0;
let keys = null;
let encrypted = null;
let originalMessage = '';

// RSA утиліти
const RSA = {
    // Перевірка простого числа
    isPrime(num) {
        if (num < 2) return false;
        if (num === 2) return true;
        if (num % 2 === 0) return false;
        
        for (let i = 3; i <= Math.sqrt(num); i += 2) {
            if (num % i === 0) return false;
        }
        return true;
    },

    // Найбільший спільний дільник
    gcd(a, b) {
        while (b !== 0) {
            [a, b] = [b, a % b];
        }
        return a;
    },

    // Розширений алгоритм Евкліда
    extendedGCD(a, b) {
        if (b === 0) return [a, 1, 0];
        
        const [gcd, x1, y1] = this.extendedGCD(b, a % b);
        const x = y1;
        const y = x1 - Math.floor(a / b) * y1;
        
        return [gcd, x, y];
    },

    // Модульна обернена функція
    modInverse(e, phi) {
        const [gcd, x] = this.extendedGCD(e, phi);
        if (gcd !== 1) return null;
        return ((x % phi) + phi) % phi;
    },

    // Модульне піднесення до степеня
    modPow(base, exp, mod) {
        let result = 1;
        base = base % mod;
        
        while (exp > 0) {
            if (exp % 2 === 1) {
                result = (result * base) % mod;
            }
            exp = Math.floor(exp / 2);
            base = (base * base) % mod;
        }
        
        return result;
    },

    // Генерація ключів
    generateKeys(p, q) {
        const n = p * q;
        const phi = (p - 1) * (q - 1);
        
        // Вибір e (зазвичай 65537, але може бути менше для малих n)
        let e = 65537;
        
        if (e >= phi) {
            e = 3;
            while (e < phi && this.gcd(e, phi) !== 1) {
                e += 2;
            }
        }
        
        if (this.gcd(e, phi) !== 1) {
            throw new Error('Не вдалося знайти підходяще e');
        }
        
        const d = this.modInverse(e, phi);
        
        if (!d) {
            throw new Error('Не вдалося обчислити d');
        }
        
        return {
            publicKey: { e, n },
            privateKey: { d, n },
            phi,
            p,
            q
        };
    },

    // Шифрування повідомлення
    encrypt(message, publicKey) {
        const { e, n } = publicKey;
        const encrypted = [];
        
        for (let i = 0; i < message.length; i++) {
            const charCode = message.charCodeAt(i);
            if (charCode >= n) {
                throw new Error('Символ занадто великий для поточних ключів');
            }
            const encryptedChar = this.modPow(charCode, e, n);
            encrypted.push(encryptedChar);
        }
        
        return encrypted;
    },

    // Дешифрування повідомлення
    decrypt(encrypted, privateKey) {
        const { d, n } = privateKey;
        let decrypted = '';
        
        for (let i = 0; i < encrypted.length; i++) {
            const decryptedChar = this.modPow(encrypted[i], d, n);
            decrypted += String.fromCharCode(decryptedChar);
        }
        
        return decrypted;
    }
};

// Оновлення UI
function updateProgress() {
    const progressFill = document.getElementById('progressFill');
    const percentage = (currentStep / 3) * 100;
    progressFill.style.width = percentage + '%';
    
    // Оновлення кроків
    const steps = document.querySelectorAll('.step');
    steps.forEach((step, index) => {
        if (index <= currentStep) {
            step.classList.add('active');
        } else {
            step.classList.remove('active');
        }
    });
}

function showStep(step) {
    const allSteps = document.querySelectorAll('.step-content');
    allSteps.forEach(s => s.classList.remove('active'));
    
    const currentStepEl = document.getElementById('step' + step);
    if (currentStepEl) {
        currentStepEl.classList.add('active');
    }
    
    currentStep = step;
    updateProgress();
}

// Валідація вводу
function validateInputs() {
    const p = parseInt(document.getElementById('inputP').value);
    const q = parseInt(document.getElementById('inputQ').value);
    
    const errorP = document.getElementById('errorP');
    const errorQ = document.getElementById('errorQ');
    const generalError = document.getElementById('generalError');
    
    errorP.classList.remove('show');
    errorQ.classList.remove('show');
    generalError.classList.remove('show');
    generalError.textContent = '';
    
    let isValid = true;
    
    if (!RSA.isPrime(p)) {
        errorP.textContent = 'Не є простим числом';
        errorP.classList.add('show');
        isValid = false;
    }
    
    if (!RSA.isPrime(q)) {
        errorQ.textContent = 'Не є простим числом';
        errorQ.classList.add('show');
        isValid = false;
    }
    
    if (p === q && RSA.isPrime(p)) {
        generalError.textContent = 'p і q повинні бути різними числами';
        generalError.classList.add('show');
        isValid = false;
    }
    
    return isValid;
}

// Генерація ключів
function generateKeys() {
    if (!validateInputs()) return;
    
    const p = parseInt(document.getElementById('inputP').value);
    const q = parseInt(document.getElementById('inputQ').value);
    
    try {
        keys = RSA.generateKeys(p, q);
        
        // Відображення ключів
        document.getElementById('publicN').textContent = keys.publicKey.n;
        document.getElementById('publicE').textContent = keys.publicKey.e;
        document.getElementById('privateN').textContent = keys.privateKey.n;
        document.getElementById('privateD').textContent = keys.privateKey.d;
        
        // Відображення обчислень
        document.getElementById('phiCalculation').textContent = 
            `φ(n) = (p-1)(q-1) = (${p}-1)(${q}-1) = ${keys.phi}`;
        
        showStep(1);
    } catch (error) {
        const generalError = document.getElementById('generalError');
        generalError.textContent = 'Помилка генерації ключів: ' + error.message;
        generalError.classList.add('show');
    }
}

// Шифрування
function encryptMessage() {
    const message = document.getElementById('messageInput').value;
    
    if (!message) {
        alert('Будь ласка, введіть повідомлення');
        return;
    }
    
    try {
        originalMessage = message;
        encrypted = RSA.encrypt(message, keys.publicKey);
        
        document.getElementById('originalMessage').textContent = message;
        document.getElementById('encryptedMessage').textContent = encrypted.join(', ');
        
        showStep(2);
    } catch (error) {
        alert('Помилка шифрування: ' + error.message);
    }
}

// Дешифрування
function decryptMessage() {
    try {
        const decrypted = RSA.decrypt(encrypted, keys.privateKey);
        
        document.getElementById('encryptedDisplay').textContent = encrypted.join(', ');
        document.getElementById('decryptedMessage').textContent = decrypted;
        
        showStep(3);
    } catch (error) {
        alert('Помилка дешифрування: ' + error.message);
    }
}

// Скидання
function reset() {
    currentStep = 0;
    keys = null;
    encrypted = null;
    originalMessage = '';
    
    document.getElementById('inputP').value = '61';
    document.getElementById('inputQ').value = '53';
    document.getElementById('messageInput').value = 'ПРИВІТ';
    
    const errors = document.querySelectorAll('.error-message');
    errors.forEach(error => error.classList.remove('show'));
    
    showStep(0);
}

// Ініціалізація при завантаженні сторінки
document.addEventListener('DOMContentLoaded', function() {
    showStep(0);
    
    // Додати обробники для валідації при введенні
    document.getElementById('inputP').addEventListener('input', validateInputs);
    document.getElementById('inputQ').addEventListener('input', validateInputs);
});