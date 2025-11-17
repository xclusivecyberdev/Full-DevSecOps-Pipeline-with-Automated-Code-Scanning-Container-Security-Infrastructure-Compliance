# Contributing to DevSecOps Pipeline

Thank you for your interest in contributing! This document provides guidelines for contributing to the project.

## Code of Conduct

- Be respectful and inclusive
- Focus on constructive feedback
- Help others learn and grow
- Report security issues responsibly

## How to Contribute

### 1. Report Bugs

**Before submitting a bug report:**
- Check existing issues
- Verify it's reproducible
- Collect relevant information

**Bug report should include:**
- Description of the issue
- Steps to reproduce
- Expected vs actual behavior
- Environment details
- Logs and error messages

### 2. Suggest Enhancements

**Enhancement proposals should include:**
- Clear description of the feature
- Use cases and benefits
- Potential implementation approach
- Any security considerations

### 3. Submit Pull Requests

**PR Guidelines:**
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Write/update tests
5. Update documentation
6. Run security scans locally
7. Commit with clear messages
8. Push to your fork
9. Open a Pull Request

**PR Requirements:**
- [ ] Code follows project style
- [ ] Tests pass
- [ ] Security scans pass
- [ ] Documentation updated
- [ ] Commit messages are clear
- [ ] No secrets in code

## Development Setup

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/Full-DevSecOps-Pipeline.git
cd Full-DevSecOps-Pipeline

# Install Python dependencies
pip install -r examples/api-service/requirements.txt

# Install Node.js dependencies
cd examples/frontend-app
npm install

# Run local security scans
cd ../..
docker build -t security-scanner security-tools/docker/scanner-toolbox
docker run -v $(pwd):/code security-scanner
```

## Coding Standards

### Python
- Follow PEP 8
- Use type hints
- Write docstrings
- Run `black` for formatting
- Run `bandit` for security

### JavaScript/TypeScript
- Follow ESLint rules
- Use TypeScript where possible
- Run security linters

### Documentation
- Use Markdown
- Keep it concise
- Include examples
- Update diagrams if needed

## Security

### Reporting Security Issues

**DO NOT** create public issues for security vulnerabilities.

Instead:
1. Email security@yourproject.com
2. Include detailed description
3. Provide steps to reproduce
4. Wait for response before disclosure

### Security Checklist

Before submitting code:
- [ ] No hardcoded secrets
- [ ] Input validation implemented
- [ ] Output encoding applied
- [ ] Authentication/authorization checked
- [ ] Error handling doesn't leak info
- [ ] Dependencies are up to date
- [ ] Security scans pass

## Testing

### Running Tests

```bash
# Python tests
pytest examples/api-service/tests

# JavaScript tests
cd examples/frontend-app
npm test

# Security scans
./security-tools/docker/scanner-toolbox/scan.sh
```

### Test Coverage

- Aim for 80%+ code coverage
- Include security test cases
- Test edge cases
- Test error handling

## Documentation

### What to Document

- New features
- API changes
- Configuration options
- Security considerations
- Breaking changes

### Documentation Style

- Clear and concise
- Include examples
- Use proper formatting
- Add diagrams where helpful

## Review Process

1. **Automated Checks**: CI/CD pipeline runs
2. **Security Review**: Security scans must pass
3. **Code Review**: At least one approval required
4. **Documentation Review**: Check docs are updated
5. **Testing**: Verify tests pass
6. **Merge**: Squash and merge

## Release Process

1. Update version numbers
2. Update CHANGELOG.md
3. Create release branch
4. Run full security audit
5. Tag release
6. Create GitHub release
7. Publish announcements

## Community

- **Discussions**: GitHub Discussions for questions
- **Issues**: GitHub Issues for bugs and features
- **Pull Requests**: For code contributions
- **Security**: Email for security issues

## Recognition

Contributors are recognized in:
- README.md contributors section
- Release notes
- GitHub contributors page

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

## Questions?

- Check existing issues and discussions
- Read the documentation
- Ask in GitHub Discussions
- Contact maintainers

Thank you for contributing! 🙏
