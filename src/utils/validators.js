function validatePhone(phone) {
    return /^[6-9]\d{9}$/.test(phone);
}

function validatePin(pin) {
    return /^\d{4}$/.test(pin);
}

function validateAmount(amount) {
    return !isNaN(amount) && amount > 0 && amount <= 50000;
}

module.exports = {
    validatePhone,
    validatePin,
    validateAmount
};