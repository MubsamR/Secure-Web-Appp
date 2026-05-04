async function test() {
    const baseURL = 'http://localhost:3001';
    try {
        console.log('Fetching CSRF token...');
        const res1 = await fetch(`${baseURL}/api/csrf-token`);
        const data1 = await res1.json();
        const csrfToken = data1.token;
        const setCookie = res1.headers.get('set-cookie');
        console.log('CSRF Token:', csrfToken);
        console.log('Set-Cookie:', setCookie);

        console.log('\nTesting Signup...');
        const res2 = await fetch(`${baseURL}/api/signup`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-csrf-token': csrfToken,
                'Cookie': setCookie ? setCookie.split(';')[0] : ''
            },
            body: JSON.stringify({ username: 'testuser', email: 'test@example.com', password: 'Password123!' })
        });
        const data2 = await res2.json();
        console.log('Signup Status:', res2.status);
        console.log('Signup Result:', data2);

    } catch (err) {
        console.error('Error:', err.message);
    }
}

test();
